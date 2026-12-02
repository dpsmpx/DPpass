package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.core.Ids
import java.util.UUID

/**
 * Ownership of a single snoozed reminder delivery. The reminder key alone
 * cannot distinguish a cancelled alarm from a newly scheduled alarm.
 */
@ConsistentCopyVisibility
data class ExpirySnoozeTicket private constructor(val key: String, val nonce: String) {
    val encoded: String get() = "$key|$nonce"

    companion object {
        fun issue(key: String): ExpirySnoozeTicket {
            require(validKey(key))
            return ExpirySnoozeTicket(key, UUID.randomUUID().toString())
        }

        fun decode(value: String): ExpirySnoozeTicket? {
            val parts = value.split('|', limit = 3)
            if (parts.size != 2 || !validKey(parts[0]) || parts[1].length != 36) return null
            val nonce = try { UUID.fromString(parts[1]) } catch (_: IllegalArgumentException) { return null }
            if (nonce.toString() != parts[1]) return null
            return ExpirySnoozeTicket(parts[0], parts[1])
        }

        private fun validKey(key: String): Boolean {
            val parts = key.split(':', limit = 4)
            return parts.size == 3 && Ids.isValid(parts[0]) &&
                (parts[1].toLongOrNull() ?: 0L) > 0 &&
                (parts[2].toIntOrNull() ?: -1) in 0..ExpiryReminderSettings.MAX_DAYS
        }

        /** A delivery owns the ticket exactly once; stale or duplicate deliveries do not consume a successor. */
        fun consume(pending: Set<String>, ticket: ExpirySnoozeTicket): Set<String>? =
            if (ticket.encoded in pending) pending - ticket.encoded else null

        /** Only alarms still corresponding to the latest due threshold remain eligible. */
        fun retained(pending: Set<String>, plan: List<ExpiryReminder>, nowMillis: Long): Set<String> =
            pending.filterTo(HashSet()) { value ->
                decode(value)?.let { ExpiryReminders.snoozeCandidate(plan, nowMillis, it.key) } != null
            }
    }
}
