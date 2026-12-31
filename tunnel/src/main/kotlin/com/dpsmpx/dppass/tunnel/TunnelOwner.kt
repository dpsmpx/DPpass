package com.dpsmpx.dppass.tunnel

/** Владелец fd с момента establish: старый TUN закрывается только после появления нового. */
class TunnelOwner {
    @Volatile
    private var handle: TunnelHandle? = null

    // D-206. Не более двух: прежний TUN и его последняя замена.
    @Volatile
    private var unconfirmed = emptyList<TunnelHandle>()

    val present: Boolean get() = handle != null || closeUncertain
    val closeUncertain: Boolean get() = unconfirmed.isNotEmpty()

    fun replace(next: TunnelHandle?) {
        check(replaceConfirmed(next)) { "TUN closure not confirmed" }
    }

    /** Принять новый fd до закрытия старого. При отказе новый всё равно принадлежит нам. */
    @Synchronized
    fun replaceConfirmed(next: TunnelHandle?): Boolean {
        check(!closeUncertain) { "TUN closure not confirmed" }
        val previous = handle
        if (previous === next) return true
        handle = next
        if (previous != null) retire(previous)
        return !closeUncertain
    }

    fun close() {
        check(closeConfirmed()) { "TUN closure not confirmed" }
    }

    /** Закрыть принятую замену даже после ошибки со старым fd. Ошибка остаётся до конца процесса. */
    @Synchronized
    fun closeConfirmed(): Boolean {
        handle?.let { retire(it) }
        handle = null
        return !closeUncertain
    }

    private fun retire(owned: TunnelHandle) {
        try {
            owned.close()
        } catch (_: Exception) {
            // Номер мог перейти другому ресурсу. Повторять close нельзя.
            unconfirmed = unconfirmed + owned
        } catch (_: LinkageError) {
            // Ошибка JNI не подтверждает, что дескриптор остался открытым.
            unconfirmed = unconfirmed + owned
        }
    }
}
