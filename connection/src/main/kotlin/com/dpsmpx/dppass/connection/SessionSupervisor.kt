package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.config.ServerProfile
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.network.NetworkAssessment

/**
 * Наблюдатель сессии (D-44): по потоку наблюдений решает «держать или
 * переподключиться». Чистая логика без Android — проверяется на хосте;
 * Android-слой (`DPpassVpnService`) снимает пробу D-32 и передаёт исход.
 *
 * Переключение — с гистерезисом модели и не чаще предела в час: смена
 * сервера сама нагрузка и сигнал фильтру (L7). Один экземпляр на сессию.
 *
 * Контекст опыта — режим сети сессии (D-64); сеть сменилась посреди сессии —
 * режим берётся заново ([changeContext], D-67), и дальше наблюдения идут в
 * контекст нового.
 */
class SessionSupervisor(
    private val model: StabilityModel,
    private val profileId: ProfileId,
    private var context: NetworkContext,
    private val maxSwitchesPerHour: Int = 4,
    private val minHoldMillis: Long = 20_000,
) {
    // D-215. Сохранённая история и другие наблюдатели с тем же NetworkContext
    // не могут подтвердить отказ в этой сети. Здесь нет идентификаторов сети.
    private var recent = StabilityStats()
    private val switches = ArrayDeque<Long>()
    private var lastSwitchMillis = Long.MIN_VALUE

    enum class Decision { HOLD, RECONNECT }

    /**
     * Режим сети сессии взят заново (D-67): следующие наблюдения — в контекст
     * [assessment] (null — режим неизвестен). Предел переключений — прежний:
     * он о сессии, а не о сети.
     */
    fun changeContext(assessment: NetworkAssessment?) {
        context = NetworkContext.of(assessment)
        recent = StabilityStats()
    }

    /** Причину отказа можно показывать только пока продолжается та же серия. */
    val inBadStreak: Boolean get() = recent.badStreak > 0

    /** Свернуть наблюдение и решить. [profile]/[assessment] — для обобщения. */
    fun onObservation(sample: StabilityObservation, profile: ServerProfile? = null, assessment: NetworkAssessment? = null): Decision {
        model.observe(profileId, context, sample, profile, assessment)
        recent = recent.fold(sample)
        val now = sample.timestampMillis
        while (switches.isNotEmpty() && now - switches.first() >= HOUR_MILLIS) switches.removeFirst()
        if (!recent.shouldRecover()) return Decision.HOLD
        // Без переполнения на начальном Long.MIN_VALUE: пока не переключались — пауза не действует.
        if (lastSwitchMillis != Long.MIN_VALUE && now - lastSwitchMillis < minHoldMillis) return Decision.HOLD
        if (switches.size >= maxSwitchesPerHour) return Decision.HOLD
        switches.addLast(now)
        lastSwitchMillis = now
        return Decision.RECONNECT
    }

    private companion object {
        const val HOUR_MILLIS = 60L * 60 * 1000
    }
}
