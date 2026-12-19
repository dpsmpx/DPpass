package com.dpsmpx.dppass.app.device

import com.dpsmpx.dppass.storage.PortableArchiveCipher

/** Synthetic cryptography only; never reads or modifies real user data. */
object PortableArchiveDeviceTests : DeviceSuite {
    override val name = "PortableArchive"
    override val cases = listOf(
        DeviceCase("independentUtf8PasswordVector") {
            val hex = "4450505355423031000102030405060708090a0b0c0d0e0f101112131415161718191a1b" +
                "590e946d021cb09139381b5f9b91d3db9a8e0301cea66ac68c3c0f9053fe2906b0750ae75d852078cafa2cd54311a6367032a5"
            val archive = hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            val password = "DPpass тестовый пароль 🔐".toCharArray()
            val expected = "synthetic archive: подписка".encodeToByteArray()
            try {
                val opened = PortableArchiveCipher.open(archive, password).valueOrNull()
                expect(opened?.contentEquals(expected) == true) { "Android crypto provider rejected portable v1 fixture" }
                opened?.fill(0)
                val sealed = PortableArchiveCipher.seal(expected, password).valueOrNull()
                expect(sealed != null) { "Android crypto provider could not seal portable v1" }
                val roundTrip = PortableArchiveCipher.open(checkNotNull(sealed), password).valueOrNull()
                expect(roundTrip?.contentEquals(expected) == true) { "Android portable round-trip failed" }
                roundTrip?.fill(0)
                checkNotNull(sealed).fill(0)
            } finally {
                password.fill('\u0000')
                expected.fill(0)
            }
        },
    )
}
