package com.dpsmpx.dppass.subscriptions

internal object SubscriptionResponseControls {
    private const val DEVICE_UNSUPPORTED = "x-hwid-not-supported"
    private const val DEVICE_LIMIT = "x-hwid-max-devices-reached"
    val singletonFields = setOf("routing", DEVICE_UNSUPPORTED, DEVICE_LIMIT)

    /** null means an invalid value, not an absent or false flag. */
    fun flag(raw: String?): Boolean? = when (raw?.trim(' ', '\t')?.lowercase()) {
        null, "", "false" -> false
        "true" -> true
        else -> null
    }

    fun ambiguous(headers: Map<String, String>): Boolean {
        val seen = HashSet<String>()
        for ((key, value) in headers) {
            val name = key.lowercase()
            if (name !in singletonFields) continue
            if (!seen.add(name)) return true
            if (name != "routing" && flag(value) == null) return true
        }
        return false
    }
}
