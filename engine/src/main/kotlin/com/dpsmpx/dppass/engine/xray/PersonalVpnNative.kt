package com.dpsmpx.dppass.engine.xray

import com.dpsmpx.dppass.engine.SocketProtector

/** Single native process slot; platform must serialize ownership and
 * call stop even if start is refused. No main-engine fallback. */
object PersonalVpnNative {
    fun start(artifact: PersonalVpnArtifact, document: PersonalVpnProtectedEgressCompiler.Document, protector: SocketProtector): Boolean {
        val payload = document.payload.reveal().encodeToByteArray()
        return try {
            XrayJni.decode(
                XrayJni.nativePersonalVpnStart(
                    payload, artifact.executable.encodeToByteArray(), artifact.digestForEngine(), protector,
                ),
            ) == XrayResult.Ok
        } catch (_: UnsatisfiedLinkError) {
            false
        } finally {
            payload.fill(0)
        }
    }

    fun snapshot(): List<PersonalVpnTraffic>? = try {
        XrayJni.nativePersonalVpnSnapshot()?.let(PersonalVpnTraffic::decode)
    } catch (_: UnsatisfiedLinkError) {
        null
    }

    fun running(): Boolean = try { XrayJni.nativePersonalVpnRunning() } catch (_: UnsatisfiedLinkError) { false }

    fun stop(): Boolean = try {
        XrayJni.decode(XrayJni.nativePersonalVpnStop()) == XrayResult.Ok
    } catch (_: UnsatisfiedLinkError) {
        false
    }
}
