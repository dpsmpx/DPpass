package com.dpsmpx.dppass.app

/**
 * Process-local service session boundary. A service must keep this owner
 * across its destruction/recreation until cleanup is positively confirmed.
 * The factory and runtime are internal, bounded worker operations. The
 * Android callback thread must only schedule a stop on a worker.
 * No Android service registration or production activation here.
 */
internal class RootHotspotServiceOwner {
    interface Runtime {
        fun start(): RootHotspotLifecycle.StartResult
        fun stop(): RootHotspotLifecycle.StopResult
        fun snapshot(): RootHotspotLifecycle.Snapshot
        fun verifyReady(): Boolean = false
    }

    enum class State { IDLE, STARTING, READY, STOPPING, CLEANUP_PENDING }
    enum class Result { READY, REFUSED, BUSY, STALE, CANCEL_REQUESTED, STOPPED, CLEANUP_PENDING }
    data class Snapshot(val state: State, val request: RootHotspotLifecycle.Request?)
    private class Owner(val request: RootHotspotLifecycle.Request, val permit: AutoCloseable) {
        var runtime: Runtime? = null
        var cancel = false
        var checking = false
    }
    private val monitor = Any()
    private var owner: Owner? = null
    private var state = State.IDLE
    private var generation = 0L

    fun snapshot(): Snapshot = synchronized(monitor) { Snapshot(state, owner?.request) }

    /** Idle generation changes even if a complete operation occurs between UI observations. */
    fun idleEpoch(): Long? = synchronized(monitor) { generation.takeIf { state == State.IDLE } }

    /** Factory must not acquire resources. The runtime start owns all side
     * effects and must publish cleanup pending if rollback is uncertain. */
    fun start(
        mode: RootHotspotAdmission.Mode,
        factory: (RootHotspotLifecycle.Request) -> Runtime,
    ): Result = startAtEpoch(mode, null, factory)

    /** Atomically reject stale queued commands, even after an intervening
     * session returned to IDLE. No factory is constructed on refusal. */
    fun startAtEpoch(
        mode: RootHotspotAdmission.Mode,
        expectedIdleEpoch: Long?,
        factory: (RootHotspotLifecycle.Request) -> Runtime,
    ): Result = startAtEpoch(mode, expectedIdleEpoch, { AutoCloseable {} }, factory)

    /** Admission is a nonblocking process permit, not platform proof.
     * It must never call back into the owner. Its exact close is nonthrowing. */
    fun startAtEpoch(
        mode: RootHotspotAdmission.Mode,
        expectedIdleEpoch: Long?,
        admission: () -> AutoCloseable?,
        factory: (RootHotspotLifecycle.Request) -> Runtime,
    ): Result {
        val operation = synchronized(monitor) {
            if (owner != null) return Result.BUSY
            if (expectedIdleEpoch != null && expectedIdleEpoch != generation) return Result.STALE
            check(generation < Long.MAX_VALUE)
            val permit = admission() ?: return Result.REFUSED
            Owner(RootHotspotLifecycle.Request(++generation, mode), permit).also {
                owner = it
                state = State.STARTING
            }
        }
        val runtime = try {
            factory(operation.request)
        } catch (failure: Throwable) {
            finish(operation, State.IDLE)
            throw failure
        }
        val cancelled = synchronized(monitor) {
            check(owner === operation && state == State.STARTING)
            operation.runtime = runtime
            operation.cancel
        }
        if (cancelled) {
            finish(operation, State.IDLE)
            return Result.STOPPED
        }
        val result = try {
            val started = runtime.start()
            when (started) {
                RootHotspotLifecycle.StartResult.READY -> {
                    val actual = runtime.snapshot()
                    check(
                        actual.state == RootHotspotLifecycle.State.READY &&
                            actual.request == operation.request && actual.session?.let(operation.request::matches) == true,
                    ) {
                        "ROOT hotspot runtime reported READY without matching bound session"
                    }
                }
                RootHotspotLifecycle.StartResult.REFUSED, RootHotspotLifecycle.StartResult.CANCELLED -> {
                    // Validate within the failure guard, including a throwing snapshot.
                    check(runtime.snapshot().state == RootHotspotLifecycle.State.IDLE) {
                        "ROOT hotspot refused without confirmed local rollback"
                    }
                }
                else -> Unit
            }
            started
        } catch (failure: Throwable) {
            // Retain even an apparently idle runtime: a thrown start does not
            // establish absence of external resources.
            finish(operation, State.CLEANUP_PENDING)
            throw failure
        }
        return when (result) {
            RootHotspotLifecycle.StartResult.READY -> {
                val published = synchronized(monitor) {
                    check(owner === operation && state == State.STARTING)
                    state = if (operation.cancel) State.STOPPING else State.READY
                    !operation.cancel
                }
                if (published) Result.READY else completeStop(operation)
            }
            RootHotspotLifecycle.StartResult.REFUSED, RootHotspotLifecycle.StartResult.CANCELLED -> {
                finish(operation, State.IDLE)
                if (result == RootHotspotLifecycle.StartResult.CANCELLED) Result.STOPPED else Result.REFUSED
            }
            else -> {
                finish(operation, State.CLEANUP_PENDING)
                Result.CLEANUP_PENDING
            }
        }
    }

    /** One bounded health pass on a worker. Stop cannot race resource
     * inspection: a matching stop requests cancellation, then this pass
     * performs exact shutdown before returning. No restart or repair. */
    fun checkReady(request: RootHotspotLifecycle.Request): Result {
        val operation = synchronized(monitor) {
            val current = owner ?: return Result.STALE
            if (current.request != request) return Result.STALE
            if (state != State.READY || current.checking) return Result.BUSY
            current.checking = true
            current
        }
        var fatal: Error? = null
        val healthy = try {
            val runtime = checkNotNull(operation.runtime)
            val before = runtime.snapshot()
            before.state == RootHotspotLifecycle.State.READY &&
                before.request == request && before.session?.let(request::matches) == true &&
                runtime.verifyReady() && runtime.snapshot() == before
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        } catch (_: Exception) { false } catch (failure: Error) {
            fatal = failure
            false
        }
        val keep = synchronized(monitor) {
            check(owner === operation && state == State.READY && operation.checking)
            operation.checking = false
            if (healthy && !operation.cancel) {
                true
            } else {
                state = State.STOPPING
                false
            }
        }
        val result = try {
            if (keep) Result.READY else completeStop(operation)
        } catch (failure: Throwable) {
            fatal?.let {
                if (it !== failure) it.addSuppressed(failure)
                throw it
            }
            throw failure
        }
        fatal?.let { throw it }
        return result
    }

    /** Callback-safe cancellation signal. Never runs ROOT work on the
     * callback thread. Startup or an in-flight health pass will shut down. */
    fun cancelInFlight(request: RootHotspotLifecycle.Request): Boolean = synchronized(monitor) {
        val current = owner
        if (current == null || current.request != request ||
            (state != State.STARTING && !current.checking)
        ) {
            false
        } else {
            current.cancel = true
            true
        }
    }

    /** Stop is exact-generation. An event from an old AP cannot stop a new
     * session. During startup it records cancellation; the startup worker
     * performs rollback before the service publishes READY. */
    fun stop(request: RootHotspotLifecycle.Request): Result = stop(request) {}

    fun stop(request: RootHotspotLifecycle.Request, onStopping: () -> Unit): Result {
        val operation = synchronized(monitor) {
            val current = owner ?: return Result.STALE
            if (current.request != request) return Result.STALE
            when (state) {
                State.STARTING -> { current.cancel = true; return Result.CANCEL_REQUESTED }
                State.STOPPING -> return Result.BUSY
                State.READY, State.CLEANUP_PENDING -> {
                    if (current.checking) {
                        current.cancel = true
                        return Result.CANCEL_REQUESTED
                    }
                    state = State.STOPPING
                }
                State.IDLE -> error("owner without state")
            }
            current
        }
        // Reporting is outside the owner lock and must not prevent cleanup.
        try { onStopping() } catch (_: Exception) { }
        return completeStop(operation)
    }

    private fun completeStop(operation: Owner): Result {
        val runtime = checkNotNull(operation.runtime)
        val stopped = try {
            runtime.stop() == RootHotspotLifecycle.StopResult.STOPPED &&
                runtime.snapshot().state == RootHotspotLifecycle.State.IDLE
        } catch (failure: Throwable) {
            finish(operation, State.CLEANUP_PENDING)
            throw failure
        }
        finish(operation, if (stopped) State.IDLE else State.CLEANUP_PENDING)
        return if (stopped) Result.STOPPED else Result.CLEANUP_PENDING
    }

    private fun finish(operation: Owner, next: State) = synchronized(monitor) {
        check(owner === operation)
        if (next == State.IDLE) {
            // Only confirmed retirement or a side-effect-free refusal may
            // release admission. CLEANUP_PENDING retains the exact permit.
            operation.permit.close()
            owner = null
        }
        state = next
    }
}
