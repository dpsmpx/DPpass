package com.dpsmpx.dppass.app.paths

import android.content.ClipboardManager
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.TunnelState
import com.dpsmpx.dppass.app.TunnelStatus
import com.dpsmpx.dppass.app.ui.Host
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [26, 29, 36])
class DeviceSelfTestPathTest {
    @Test
    fun oneTapCopiesOnlyTheCompletedReport() = Act().use { act ->
        val activity = act.launch()
        fun clipboard() = act.d.main {
            activity.getSystemService(ClipboardManager::class.java).primaryClip?.getItemAt(0)?.text.toString()
        }
        try {
            act.clipboard("old-clipboard")
            act.d.main {
                TunnelState.set(TunnelStatus.Connecting("private-profile"))
                (activity as Host).showTab(Host.TAB_SETTINGS)
            }
            act.tap(activity, activity.getString(R.string.self_test_start))
            act.waitFor(activity, activity.getString(R.string.self_test_copied), 30_000)
            val report = clipboard()
            assertTrue(report.startsWith("DPpass self-test v2"))
            assertTrue("network SKIPPED" in report)
            assertTrue("scope=unverified playback=off" in report)
            assertTrue("seal_ms=" in report && "open_ms=" in report)
            assertTrue("xray_validate PASS" in report, report)
            assertTrue("dpts_compile PASS" in report, report)
            assertTrue("routing_block PASS" in report, report)
            assertTrue("wireguard_import PASS" in report)
            assertTrue("profiles=synthetic validation_only=true" in report)
            assertTrue("profiles_total=17 imported_compiled=17 native_accepted=17 native_partial=0 native_failed=0" in report, report)
            assertTrue("unified_apk_layout " in report, report)
            assertFalse("v2fly_worker" in report || "personal_worker" in report || "v2fly_comparison_plan" in report)
            assertTrue("https_proxy_tls_guard PASS" in report)
            val checks = listOf(
                "vless_xhttp", "vless_grpc", "vmess_singbox", "trojan_clash", "shadowsocks_xray", "hysteria2",
                "wireguard_conf", "socks4", "socks5", "http_proxy", "https_proxy", "socks4a", "socks5_singbox",
                "shadowsocks_2022", "hysteria2_upstream", "vless_vision", "vless_vision_udp443",
            )
            for (check in checks) assertTrue("config_$check PASS config_only " in report, report)
            assertFalse("test-password" in report || "proxy.example.test" in report || "192.0.2.1" in report)
            assertFalse("2001:db8" in report || "00000000-0000" in report || "AAECAwQFBgc" in report)
            assertTrue("archive_roundtrip PASS" in report)
            assertFalse("private-profile" in report)
            assertFalse("old-clipboard" in report)
            act.clipboard("another-value")
            act.tap(activity, activity.getString(R.string.self_test_copy))
            assertEquals(report, clipboard())
            act.clipboard("preserve-on-cancel")
            act.d.main {
                act.tap(activity, activity.getString(R.string.self_test_retry))
                act.tap(activity, activity.getString(android.R.string.cancel))
            }
            act.waitFor(activity, activity.getString(R.string.self_test_retry))
            assertTrue(act.shows(activity, activity.getString(R.string.self_test_cancelled)))
            assertEquals("preserve-on-cancel", clipboard())
        } finally {
            act.d.main { TunnelState.set(TunnelStatus.Idle) }
        }
    }
}
