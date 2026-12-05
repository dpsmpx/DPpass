package com.dpsmpx.dppass.app

import android.content.Context
import android.net.ConnectivityManager
import android.os.SystemClock
import com.dpsmpx.dppass.engine.xray.PersonalVpnNative
import com.dpsmpx.dppass.engine.xray.PersonalVpnProtectedEgressCompiler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** Lifetime outlives Android Service destruction so uncertain native
 * cleanup cannot release the registry/storage lease prematurely. */
internal object PersonalVpnProcessHost {
    val owner = PersonalVpnRunOwner(SystemClock::elapsedRealtime)
    val state = owner.state
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    fun start(context: Context, r: PersonalVpnRunOwner.Request) {
        val app = context.applicationContext
        scope.launch {
            var lease = false
            var attempted = false
            var failed = false
            try {
                if (r.cancelled.get()) return@launch
                if (TunnelState.status.value != TunnelStatus.Idle ||
                    !AppGraph.storageRecovery.acquirePersonalVpnServer()
                ) {
                    failed = true
                    return@launch
                }
                lease = true
                val graph = AppGraph.graph(app)
                val artifact = AndroidPersonalVpnArtifact.resolve(app).valueOrNull()
                val network = PersonalVpnPhysicalNetwork.select(app.getSystemService(ConnectivityManager::class.java))
                val targets = PersonalVpnProtectedEgressCompiler.Transport.entries.map {
                    PersonalVpnProtectedEgressCompiler.Target(r.dns, 53, it, dns = true)
                }
                val plan = graph.personalVpn.protectedPlan(r.port, targets).valueOrNull()
                if (artifact == null || network == null || plan == null) {
                    failed = true
                    return@launch
                }
                if (r.cancelled.get()) return@launch
                if (!network.current() || TunnelState.status.value != TunnelStatus.Idle) {
                    failed = true
                    return@launch
                }
                attempted = true
                if (!PersonalVpnNative.start(artifact, plan, network.protector())) {
                    failed = true
                    return@launch
                }
                if (!owner.ready(r)) return@launch
                while (!r.cancelled.get()) {
                    if (!network.current() || !PersonalVpnNative.running() || TunnelState.status.value != TunnelStatus.Idle) {
                        failed = true
                        break
                    }
                    delay(1_000)
                }
            } catch (_: Exception) {
                failed = true
            } finally {
                owner.stopping(r)
                val cleaned = !attempted || stopNative()
                if (cleaned && lease) AppGraph.storageRecovery.releasePersonalVpnServer()
                owner.finish(r, cleaned, failed)
            }
        }
    }

    private fun stopNative(): Boolean = try {
        PersonalVpnNative.stop()
    } catch (_: Exception) {
        false
    }

    fun stop(id: String?) {
        owner.stop(id)
        val r = owner.retry(id) ?: return
        scope.launch {
            val cleaned = stopNative()
            if (cleaned) AppGraph.storageRecovery.releasePersonalVpnServer()
            owner.finish(r, cleaned, failed = false)
        }
    }
}
