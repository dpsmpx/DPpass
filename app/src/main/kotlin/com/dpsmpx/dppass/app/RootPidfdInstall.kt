package com.dpsmpx.dppass.app

/** Called only inside the adapter lifecycle lock, after old cleanup. */
internal object RootPidfdInstall {
    private fun quote(raw: String) = "'" + raw.replace("'", "'\\''") + "'"

    fun script(
        directory: String, source: String, digest: String,
        helper: RootPackagedHelper = RootPackagedHelper.PIDFD,
    ): String {
        require(digest.matches(Regex("[0-9a-f]{64}")))
        val dir = quote(directory)
        val target = quote("$directory/${helper.executable}")
        val input = quote(source)
        val maxBytes = RootPidfdCleanup.MAX_HELPER_BYTES
        return listOf(
            "(", "set -f", "umask 077",
            "test -d $dir && test ! -L $dir || exit 1",
            "test \"\$(stat -c %u $dir)\" = \"\$(id -u)\" || exit 1",
            "test ! -L $target && { test ! -e $target || test -f $target; } || exit 1",
            "test -f $input && test ! -L $input || exit 1",
            "size=\$(stat -c %s $input) || exit 1",
            "test \"\$size\" -gt 0 && test \"\$size\" -le $maxBytes || exit 1",
            "tmp=\$(mktemp " + quote("$directory/.${helper.executable}.XXXXXX") + ") || exit 1",
            "trap 'rm -f \"\$tmp\"' EXIT",
            "cp $input \"\$tmp\" || exit 1",
            "size=\$(stat -c %s \"\$tmp\") || exit 1",
            "test \"\$size\" -gt 0 && test \"\$size\" -le $maxBytes || exit 1",
            "actual=\$(sha256sum \"\$tmp\") || exit 1",
            "test \"\${actual%% *}\" = " + quote(digest) + " || { echo 'ROOT: helper checksum mismatch'; exit 1; }",
            "chmod 700 \"\$tmp\" || exit 1",
            RootPidfdCleanup.helperAdmission("\"\$tmp\"", kind = helper),
            "mv -f \"\$tmp\" $target || exit 1",
            // Availability is diagnostic until strict ownership migration
            // is integrated. No signals or firewall mutations here.
            if (helper == RootPackagedHelper.PIDFD) {
                "if $target probe; then :; else echo 'ROOT: pidfd unavailable'; fi"
            } else {
                ":"
            },
            ") || exit 1",
        ).joinToString("\n")
    }
}
