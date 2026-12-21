package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.SubscriptionId
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.subscriptions.FetchedPayload
import com.dpsmpx.dppass.subscriptions.SubscriptionFetcher
import com.dpsmpx.dppass.subscriptions.SubscriptionRequest

internal object SubscriptionFlowFixtures {
    const val URL = "https://sub.example.com/api/sub/token-0123456789"
    const val LINKS = "vless://00000000-0000-4000-8000-000000000031@203.0.113.31:443?security=tls&sni=a.example.com#A\n" +
        "trojan://test-password-1@198.51.100.32:443?sni=b.example.com#B\n"

    class Fetcher(var body: String, var headers: Map<String, String> = emptyMap()) : SubscriptionFetcher {
        val requests = mutableListOf<SubscriptionRequest>()
        override suspend fun fetch(request: SubscriptionRequest, policy: com.dpsmpx.dppass.subscriptions.FetchPolicy) =
            Outcome.Success(FetchedPayload(body.toByteArray(), headers, 0)).also { requests += request }
    }

    fun added(core: DPpassCore): SubscriptionId = core.subscriptions.add(URL, null).valueOrNull()!!.id
}
