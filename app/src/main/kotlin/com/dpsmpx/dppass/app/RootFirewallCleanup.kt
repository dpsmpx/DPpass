package com.dpsmpx.dppass.app

/**
 * Remove only exact rules belonging to an adapter. A failed -C is not
 * proof of absence: a successful fresh listing must also contain no
 * matching ownership marker. Unexpected rules are never deleted here.
 */
internal object RootFirewallCleanup {
    enum class Kind(val table: String, val marker: String) {
        SOCKET("nat", "(^|[[:space:]])--comment[[:space:]]+(\"dppass-byedpi\"|'dppass-byedpi'|dppass-byedpi)([[:space:]]|$)"),
        ROOT_SOCKET("nat", "(^|[[:space:]])--comment[[:space:]]+(\"dppass-root-socket\"|'dppass-root-socket'|dppass-root-socket)([[:space:]]|$)"),
        PACKET("mangle", "(^|[[:space:]])--queue-num[[:space:]]+20529([[:space:]]|$)"),
        ROOT_PACKET("mangle", "(^|[[:space:]])--comment[[:space:]]+(\"dppass-root-packet\"|'dppass-root-packet'|dppass-root-packet)([[:space:]]|$)"),
    }

    enum class Chain { OUTPUT, INPUT }

    private fun quote(raw: String) = "'" + raw.replace("'", "'\\''") + "'"

    /** Require exactly one built-in chain policy and only its rule records. */
    private fun validateListing(chain: Chain = Chain.OUTPUT): List<String> = listOf(
        "policy_count=\$(printf '%s\\n' \"\$listing\" | grep -Ec " +
            quote("^-P $chain (ACCEPT|DROP)$") + ") || exit 1",
        "test \"\$policy_count\" -eq 1 || { echo 'ROOT: invalid $chain policy'; exit 1; }",
        "printf '%s\\n' \"\$listing\" | grep -Ev " +
            quote("^(-P $chain (ACCEPT|DROP)|-A $chain .+)$") + " >/dev/null",
        "test \"\$?\" -eq 1 || { echo 'ROOT: invalid $chain listing'; exit 1; }",
    )

    // For an inaccessible optional IPv6 table, a persisted intent means
    // cleanup cannot be confirmed. Old installs lacking intent metadata
    // retain the legacy optional-table behavior, pending migration tests.
    fun remove(
        kind: Kind, command: String, rules: List<String>, optional: Boolean = false,
        intentFile: String? = null, chain: Chain = Chain.OUTPUT,
        retireIntent: Boolean = true,
    ): String {
        require(command == "iptables" || command == "ip6tables")
        require(rules.isNotEmpty())
        require(!optional || intentFile != null)
        require(retireIntent || intentFile != null)
        val prefix = "$command -t " + kind.table
        val body = buildList {
            add("set +e")
            if (intentFile != null) {
                val intent = quote(intentFile)
                add("test ! -L $intent && { test ! -e $intent || test -f $intent; } || exit 1")
            }
            add("if ! listing=\$( $prefix -S $chain 2>/dev/null ); then")
            if (optional) {
                val intent = quote(requireNotNull(intentFile))
                add("if test -e $intent || test -L $intent; then echo 'ROOT: IPv6 cleanup unconfirmed'; exit 1; fi")
                add("exit 0")
            } else {
                add("echo 'ROOT: firewall listing unavailable'; exit 1")
            }
            add("fi")
            addAll(validateListing(chain))
            for (rule in rules) {
                add("remaining=32")
                add("while $prefix -C $chain $rule 2>/dev/null; do")
                add("test \"\$remaining\" -gt 0 || { echo 'ROOT: firewall cleanup bound exceeded'; exit 1; }")
                add("$prefix -D $chain $rule || exit 1")
                add("remaining=\$((remaining-1))")
                add("done")
            }
            add("listing=\$( $prefix -S $chain ) || { echo 'ROOT: firewall verification unavailable'; exit 1; }")
            addAll(validateListing(chain))
            add("printf '%s\\n' \"\$listing\" | grep -E " + quote(kind.marker) + " >/dev/null")
            add("status=\$?")
            add("test \"\$status\" -eq 1 || { echo 'ROOT: firewall rules remain or verification failed'; exit 1; }")
            if (intentFile != null && retireIntent) add("rm -f " + quote(intentFile) + " || exit 1")
            add("exit 0")
        }
        return "(\n" + body.joinToString("\n") + "\n) || exit 1"
    }

    /**
     * Optional IPv6 activation, under the lifecycle lock and after cleanup.
     * A missing command or inaccessible table is not a positive capability.
     * A successful but malformed listing is an error, not an optional skip.
     */
    fun optionalIPv6(kind: Kind, intentFile: String, install: List<String>): String {
        require(install.isNotEmpty())
        val intent = quote(intentFile)
        return buildList {
            add("test ! -e $intent && test ! -L $intent || { echo 'ROOT: unresolved IPv6 intent'; exit 1; }")
            add("if listing=\$( ip6tables -t " + kind.table + " -S OUTPUT 2>/dev/null ); then")
            // grep returns 1 for a valid listing with no unexpected lines.
            // Confine set +e to validation; the installation retains -e.
            add("(\nset +e\n" + validateListing().joinToString("\n") + "\n) || exit 1")
            addAll(install)
            add("else")
            add("echo 'ROOT: optional IPv6 table unavailable'")
            add("fi")
        }.joinToString("\n")
    }

    /** Persist intent before installing the first IPv6 rule. The parent
     * directory is private and the caller holds the lifecycle lock. */
    fun markIntent(path: String): String {
        val file = quote(path)
        return "test ! -L $file && { test ! -e $file || test -f $file; } || exit 1\n" +
            "printf '%s\\n' v1 > $file || exit 1"
    }
}
