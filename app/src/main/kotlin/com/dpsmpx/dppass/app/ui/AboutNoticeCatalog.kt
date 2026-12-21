package com.dpsmpx.dppass.app.ui

/** Required core notices and optional notices that actually exist in this APK. */
internal object AboutNoticeCatalog {
    data class Group(
        val directory: String,
        val title: String,
        val files: List<String>,
        val required: Boolean = false,
        val reviewPending: Boolean = false,
    )

    private val groups = listOf(
        Group("notices", "DPpass / Xray / Kotlin / Go", listOf("NOTICES.txt"), required = true),
        Group("geodata", "DB-IP / domain-list-community", listOf("NOTICE.txt"), required = true),
        Group("zapret2", "Zapret2 · MIT", listOf("LICENSE.txt")),
        Group("byedpi", "ByeDPI · MIT", listOf("SOURCE.txt", "LICENSE.txt")),
        Group("localdpi", "ByeDPI native module · MIT", listOf("SOURCE.txt", "LICENSE.txt")),
        Group("alpine", "Alpine / PRoot", listOf("NOTICE.txt", "GPL-2.0.txt", "PACKAGES.txt"), reviewPending = true),
        Group("v2fly", "V2Fly · MIT (core)", listOf("NOTICES.txt", "manifest.json"), reviewPending = true),
        Group("personal-vpn", "Personal VPN / Xray", listOf("manifest.json"), reviewPending = true),
    )

    fun installed(list: (String) -> List<String>): List<Group> = groups.filter { it.required || list(it.directory).isNotEmpty() }

    /** Keep each TextView small even when a notice contains one long section. */
    fun split(text: String): List<String> = text.split(Regex("(?m)^(?=--- \\[)")).flatMap { section ->
        section.trim().chunked(8192).filter { it.isNotBlank() }
    }
}
