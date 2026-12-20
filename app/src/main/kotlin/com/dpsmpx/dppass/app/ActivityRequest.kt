package com.dpsmpx.dppass.app

/** MainActivity and its document pickers share a callback. Keep codes stable across activity recreation. */
internal enum class ActivityRequest(val code: Int) {
    VPN(1),
    NOTIFICATIONS(2),
    FILE(3),
    QR(4),
    EXPORT(5),
    CAMERA(6),
    DPTS_FILE(7),
    ARCHIVE_EXPORT(8),
    ARCHIVE_IMPORT(9),
    PERSONAL_CLIENT(10),
    CANDIDATE(11),
}
