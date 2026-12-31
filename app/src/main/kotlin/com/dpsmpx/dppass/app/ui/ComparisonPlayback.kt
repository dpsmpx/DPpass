package com.dpsmpx.dppass.app.ui

import android.annotation.SuppressLint
import android.view.View
import android.webkit.CookieManager
import android.webkit.RenderProcessGoneDetail
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import com.dpsmpx.dppass.app.NetworkComparison.Observation
import com.dpsmpx.dppass.app.NetworkComparison.Result
import com.dpsmpx.dppass.core.Clock
import kotlinx.coroutines.delay
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import kotlin.coroutines.resume

/** Official sample embed. Playback results apply to the web player only. */
internal object ComparisonPlayback {
    private data class Snapshot(val state: Int, val time: Double, val duration: Double, val error: String)

    @SuppressLint("SetJavaScriptEnabled") // Fixed IFrame API document, no native JavaScript interface.
    suspend fun measure(container: FrameLayout, stable: () -> Boolean = { true }): List<Observation> {
        val started = Clock.MONOTONIC.nowMillis()
        fun row(check: String, result: Result, reason: String) = Observation(check, result, reason, Clock.MONOTONIC.nowMillis() - started)
        if (!stable()) return listOf(row("youtube_web_start", Result.SKIPPED, "route_changed"))
        val web = try {
            WebView(container.context)
        } catch (_: RuntimeException) {
            return listOf(row("youtube_web_start", Result.SKIPPED, "webview_unavailable"))
        }
        var rendererGone = false
        try {
            web.settings.apply {
                javaScriptEnabled = true
                mediaPlaybackRequiresUserGesture = false
                allowFileAccess = false
                allowContentAccess = false
            }
            CookieManager.getInstance().setAcceptThirdPartyCookies(web, false)
            web.webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean = request.isForMainFrame

                override fun onRenderProcessGone(view: WebView, detail: RenderProcessGoneDetail): Boolean {
                    rendererGone = true
                    container.removeView(view)
                    view.destroy()
                    return true
                }
            }
            container.visibility = View.VISIBLE
            container.addView(web, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, Ui.dp(container.context, 230)))
            val results = ArrayList<Observation>(3)
            // D-200. Родительская страница IFrame принадлежит приложению.
            val origin = embedOrigin(container.context.packageName)
                ?: return listOf(row("youtube_web_start", Result.SKIPPED, "player_origin_unavailable"))
            web.loadDataWithBaseURL(origin, PAGE, "text/html", "UTF-8", null)
            suspend fun until(timeout: Long, condition: (Snapshot) -> Boolean): Snapshot? = withTimeoutOrNull(timeout) {
                var previous: Snapshot? = null
                while (!rendererGone && stable()) {
                    val state = web.snapshot()
                    if (state != null && (state.error.isNotEmpty() || condition(state))) return@withTimeoutOrNull state
                    previous = state
                    delay(450)
                }
                previous?.copy(error = if (rendererGone) "renderer_gone" else "route_changed")
            }

            val first = until(23_000) { it.state == 1 && it.time > 0.3 }
            if (first == null || first.error.isNotEmpty()) {
                results += row("youtube_web_start", Result.INCONCLUSIVE, first?.error?.takeIf(String::isNotEmpty) ?: "player_start_unconfirmed")
                return results
            }
            results += row("youtube_web_start", Result.PASS, "playing")
            var interrupted = false
            val playingSince = Clock.MONOTONIC.nowMillis()
            var lastAt = playingSince
            var previousTime = first.time
            val continuous = until(37_000) {
                val now = Clock.MONOTONIC.nowMillis()
                val jump = it.time - previousTime
                if (it.state != 1 || jump < -0.5 || jump > (now - lastAt) / 1_000.0 + 2.0) interrupted = true
                previousTime = it.time
                lastAt = now
                interrupted || (it.time - first.time >= 30.0 && now - playingSince >= 30_000L)
            }
            val passed = !interrupted && continuous != null && continuous.error.isEmpty()
            results += row(
                "youtube_web_30s", if (passed) Result.PASS else Result.INCONCLUSIVE,
                if (passed) "playhead_advanced_30s" else continuous?.error?.takeIf(String::isNotEmpty) ?: "continuous_playback_unconfirmed",
            )
            if (rendererGone || !stable()) return results
            val beforeSeek = web.snapshot()
            val target = if (beforeSeek != null && beforeSeek.time >= 17) 8 else 35
            if (beforeSeek == null || beforeSeek.duration <= target + 3 || kotlin.math.abs(beforeSeek.time - target) < 8) {
                results += row("youtube_web_seek", Result.INCONCLUSIVE, "seek_target_unavailable")
                return results
            }
            if (rendererGone || !stable()) return results
            web.evaluateJavascript("if (window.player && player.seekTo) { player.seekTo($target, true); player.playVideo(); }") { }
            var sawSeek = false
            val seek = until(12_000) {
                if (it.time in (target - 1.0)..(target + 2.0)) sawSeek = true
                sawSeek && it.state == 1 && it.time > target + 2.0
            }
            val resumed = sawSeek && seek != null && seek.error.isEmpty()
            results += row(
                "youtube_web_seek", if (resumed) Result.PASS else Result.INCONCLUSIVE,
                if (resumed) "playback_after_seek" else seek?.error?.takeIf(String::isNotEmpty) ?: "seek_unconfirmed",
            )
            return results
        } finally {
            if (!rendererGone) {
                container.removeView(web)
                web.destroy()
            }
            container.visibility = View.GONE
        }
    }

    private suspend fun WebView.snapshot(): Snapshot? = withTimeoutOrNull(1_500) {
        suspendCancellableCoroutine { continuation ->
            evaluateJavascript("window.probe && window.probe()") { text ->
                val result = runCatching {
                    val json = JSONObject(text)
                    val error = safeError(json.optString("error"))
                    Snapshot(json.optInt("state", -1), json.optDouble("time", 0.0), json.optDouble("duration", 0.0), error)
                }.getOrNull()
                if (continuation.isActive) continuation.resume(result)
            }
        }
    }

    internal fun embedOrigin(packageName: String): String? = when (packageName) {
        "com.dpsmpx.dppass", "com.dpsmpx.dppass.v2fly", "com.dpsmpx.dppass.personalvpn" -> "https://$packageName/"
        else -> null
    }

    private val playerCode = Regex("player_error_-?[0-9]{1,3}")

    internal fun safeError(value: String): String = when {
        value.isEmpty() || value == "player_script_unavailable" || value == "autoplay_blocked" -> value
        playerCode.matches(value) -> value
        else -> "player_error_unknown"
    }

    private const val PAGE = """
        <!doctype html><meta name="viewport" content="width=device-width,initial-scale=1">
        <meta name="referrer" content="strict-origin-when-cross-origin">
        <style>body{margin:0;background:#111}iframe{width:100%;height:100vh;border:0}</style>
        <div id="video"></div><script>
        window.player=null; let state=-1,error='';
        window.probe=()=>({state:state,time:player?.getCurrentTime?.()||0,duration:player?.getDuration?.()||0,error:error});
        function onYouTubeIframeAPIReady(){
          window.player=new YT.Player('video',{videoId:'M7lc1UVf-VE',playerVars:{origin:location.origin,playsinline:1},events:{
            onReady:e=>{e.target.mute();e.target.playVideo()},onStateChange:e=>state=e.data,
            onError:e=>error='player_error_'+e.data,onAutoplayBlocked:()=>error='autoplay_blocked'
          }});
        }
        </script><script src="https://www.youtube.com/iframe_api" onerror="error='player_script_unavailable'"></script>
    """
}
