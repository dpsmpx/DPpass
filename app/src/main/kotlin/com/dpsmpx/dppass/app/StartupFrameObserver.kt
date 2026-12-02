package com.dpsmpx.dppass.app

import android.os.Handler
import android.os.Looper
import android.os.Process
import android.os.SystemClock
import android.view.FrameMetrics
import android.view.Window
import java.util.concurrent.atomic.AtomicBoolean

/** Main-thread window listener. Removed on first eligible delivery, loss, or Activity stop. */
internal class StartupFrameObserver private constructor(
    private val window: Window,
    private val timing: FirstFrameTiming,
) : AutoCloseable {
    private var registered = false
    private val listener = Window.OnFrameMetricsAvailableListener { _, metrics, dropped ->
        if (registered) {
            val sample = timing.observe(
                metrics.getMetric(FrameMetrics.FIRST_DRAW_FRAME) == 1L,
                dropped, metrics.getMetric(FrameMetrics.TOTAL_DURATION), SystemClock.elapsedRealtime(),
            )
            if (timing.finished) close()
            if (sample != null) {
                StartupPerformance.recordDuration(StartupPerformance.Phase.ACTIVITY_FIRST_FRAME_CALLBACK, sample.callbackMs)
                StartupPerformance.recordDuration(StartupPerformance.Phase.ACTIVITY_FIRST_FRAME_DURATION, sample.frameMs)
                sample.processAgeMs?.let {
                    StartupPerformance.recordDuration(StartupPerformance.Phase.PROCESS_FIRST_ACTIVITY_FRAME_CALLBACK, it)
                }
            }
        }
    }

    override fun close() {
        timing.close()
        if (!registered) return
        registered = false
        runCatching { window.removeOnFrameMetricsAvailableListener(listener) }
    }

    companion object {
        private val firstActivity = AtomicBoolean(false)
        fun claimFirstActivity(): Boolean = firstActivity.compareAndSet(false, true)

        fun attach(window: Window, activityStarted: Long, firstActivity: Boolean): StartupFrameObserver? {
            val processStart = if (firstActivity) Process.getStartElapsedRealtime() else null
            val observer = StartupFrameObserver(window, FirstFrameTiming(activityStarted, processStart))
            return try {
                window.addOnFrameMetricsAvailableListener(observer.listener, Handler(Looper.getMainLooper()))
                observer.registered = true
                observer
            } catch (_: RuntimeException) {
                observer.close()
                null
            }
        }
    }
}
