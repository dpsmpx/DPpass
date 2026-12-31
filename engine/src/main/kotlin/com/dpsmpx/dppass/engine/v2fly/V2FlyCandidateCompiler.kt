package com.dpsmpx.dppass.engine.v2fly

import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.config.ConfigValidator
import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.config.SecuritySpec
import com.dpsmpx.dppass.config.TransportSpec
import com.dpsmpx.dppass.core.Checksums
import com.dpsmpx.dppass.core.Host
import com.dpsmpx.dppass.core.IpAddress
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.CompilePlan
import com.dpsmpx.dppass.engine.CompiledConfig
import com.dpsmpx.dppass.engine.xray.XrayBackend
import com.dpsmpx.dppass.engine.xray.XrayCompiler
import com.dpsmpx.dppass.routing.DnsRoute
import com.dpsmpx.dppass.routing.DnsTransport

/**
 * One compilation for both experimental paths. Only the unchanged baseline
 * may go to ordinary Xray. The placeholder and worker must be submitted
 * together to the verified worker entry point. Never log any payload.
 */
internal class V2FlyCandidateConfig(
    val profileId: ProfileId,
    private val baseline: CompiledConfig,
    private val bridge: String,
    private val worker: String,
) {
    val workerVersion: String get() = "5.53.0"
    val bridgeVersion: String get() = XrayBackend.VERSION
    val bridgeChecksum: String get() = Checksums.sha256(bridge)
    val workerChecksum: String get() = Checksums.sha256(worker)

    fun baselinePayloadForEngine(): String = baseline.payloadForEngine()
    fun bridgePayloadForEngine(): String = bridge
    fun workerPayloadForEngine(): String = worker

    override fun toString(): String = "V2FlyCandidateConfig(profile=$profileId, worker=$workerVersion, bridge=$bridgeVersion)"
}

/**
 * Compiler for the currently proven VMess AEAD/TCP/TLS worker.
 * Numeric destinations only: no domain bootstrap, TLS fingerprint,
 * custom ALPN, local/share input, Windows system TUN or server-side
 * ClientHello experiments. Xray retains the routing and DNS policy.
 * Not registered as an available application backend until runtime
 * and physical acceptance are implemented.
 */
internal class V2FlyCandidateCompiler(private val xray: XrayCompiler = XrayCompiler()) {
    fun compile(ir: ConfigIr, plan: CompilePlan): Outcome<V2FlyCandidateConfig> {
        val index = ir.profiles.indexOfFirst { it.id == plan.profileId }
        if (index < 0) return Outcome.failure(DiagCode.PROFILE_NOT_FOUND, "V2Fly: профиль не найден", "$.profiles")
        val profile = ir.profiles[index]
        val path = "$.profiles[$index]"
        val problems = ConfigValidator.validateProfile(profile, path).toMutableList()
        fun reject(at: String, message: String) {
            problems += Diagnostic.error(DiagCode.CAPABILITY_FEATURE_UNSUPPORTED, message, at)
        }

        val protocol = profile.protocol as? ProtocolSpec.Vmess
        val tls = profile.security as? SecuritySpec.Tls
        val address = (profile.endpoint.host as? Host.Ip)?.address
        if (protocol == null) reject("$path.protocol", "V2Fly: пока только VMess AEAD")
        if (profile.transport != TransportSpec.Tcp) reject("$path.transport", "V2Fly: пока только TCP")
        if (tls == null) {
            reject("$path.security", "V2Fly: требуется проверяемый TLS")
        } else {
            if (tls.alpn.isNotEmpty()) reject("$path.security.alpn", "V2Fly: заданный ALPN не поддерживается")
            if (tls.fingerprint != null) reject("$path.security.fingerprint", "V2Fly: заданный TLS fingerprint не поддерживается")
        }
        if (address == null || !usableAddress(address)) {
            reject("$path.server", "V2Fly: требуется числовой unicast IP сервера")
        }
        if (plan.local != null || plan.share != null || plan.systemTun != null ||
            plan.splitClientHello || plan.desync != null || !plan.splitSites.isEmpty
        ) {
            reject("$.outbounds", "V2Fly: дополнительные входы, системный TUN и эксперименты пока не поддерживаются")
        }
        for ((i, server) in ir.dns.servers.withIndex()) {
            if (server.route != DnsRoute.TUNNEL) continue
            val endpoint = when (val transport = server.transport) {
                is DnsTransport.Udp -> transport.server
                is DnsTransport.Tcp -> transport.server
                else -> null
            }
            if ((endpoint?.host as? Host.Ip)?.address?.let(::usableAddress) != true) {
                reject("$.dns.servers[$i]", "V2Fly: DNS через worker пока только UDP/TCP по числовому IP")
            }
        }
        if (problems.any { it.isError }) return Outcome.Failure(problems)
        checkNotNull(protocol)
        checkNotNull(tls)
        checkNotNull(address)
        val worker = Json.write(
            Json.obj(
                "address" to Json.str(address.toString()),
                "port" to Json.num(profile.endpoint.port),
                "id" to Json.str(protocol.id.reveal().lowercase()),
                "server_name" to Json.str(tls.serverName?.let(Host::normalizeDomain) ?: address.toString()),
                "cipher" to Json.str(protocol.cipher.wire),
            ),
            pretty = false,
        )

        val compiled = xray.compile(ir, plan)
        if (compiled is Outcome.Failure) return Outcome.Failure(problems + compiled.diagnostics)
        val baseline = checkNotNull(compiled.valueOrNull())
        val original = Json.parse(baseline.payloadForEngine()) as JsonObject
        val outbounds = (original["outbounds"] as JsonArray).items
        val proxy = outbounds.filter { (it as? JsonObject)?.get("tag") == JsonString(XrayBackend.TAG_PROXY) }
        if (proxy.size != 1 || (proxy.single() as JsonObject)["protocol"] != JsonString("vmess")) {
            return Outcome.failure(DiagCode.BACKEND_REJECTED_CONFIG, "V2Fly: отсутствует однозначный исходящий proxy", "$.outbounds")
        }
        val placeholder = Json.obj(
            "tag" to Json.str(XrayBackend.TAG_PROXY),
            "protocol" to Json.str("blackhole"),
        )
        val bridge = Json.write(
            JsonObject(original.fields + ("outbounds" to Json.arr(outbounds.map { if (it === proxy.single()) placeholder else it }))),
            pretty = false,
        )
        return Outcome.Success(V2FlyCandidateConfig(profile.id, baseline, bridge, worker), problems + compiled.diagnostics)
    }

    private fun usableAddress(address: IpAddress): Boolean {
        val bytes = address.toBytes()
        // Reject IPv4-mapped IPv6 to keep the compiler and Go worker
        // in agreement on the address family and TLS IP identity.
        if (address.isV6 && bytes.take(10).all { it == 0.toByte() } &&
            bytes[10] == 0xff.toByte() && bytes[11] == 0xff.toByte()
        ) {
            return false
        }
        if (bytes.all { it == 0.toByte() }) return false
        val first = bytes[0].toInt() and 0xff
        return if (address.isV4) first !in 224..239 && !bytes.all { it == 0xff.toByte() } else first != 0xff
    }
}
