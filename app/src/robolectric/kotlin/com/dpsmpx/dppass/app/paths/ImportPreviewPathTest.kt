package com.dpsmpx.dppass.app.paths

import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.device.expect
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [26, 29, 36])
class ImportPreviewPathTest {
    @Test
    fun duplicatePreviewAgreesWithActivatedServerCount() {
        Act().use { act ->
            val c = act.context
            val a = act.launch()
            val link = "trojan://synthetic-password@198.51.100.32:443?sni=b.example.com"
            act.clipboard("$link#First\n$link#PrivateAlias")
            act.tap(a, c.getString(R.string.tab_subscriptions))
            act.tap(a, c.getString(R.string.add_title))
            act.tap(a, c.getString(R.string.import_clipboard))
            act.waitFor(a, c.getString(R.string.import_links_checked, 1, 0, 1, 0, 0))
            expect(!act.shows(a, "PrivateAlias")) { "дубликат раскрыл имя в сводке" }
            expect(act.graph(a).core.activation.state.activeConfig == null) { "профиль применён без подтверждения" }
            act.tap(a, c.getString(R.string.import_links_add))
            act.waitFor(a, c.resources.getQuantityString(R.plurals.servers_count, 1, 1))
            val profiles = act.graph(a).core.activation.state.activeConfig?.profiles
            expect(profiles?.singleOrNull()?.name == "First") { "набор серверов не совпал со сводкой" }
        }
    }
}
