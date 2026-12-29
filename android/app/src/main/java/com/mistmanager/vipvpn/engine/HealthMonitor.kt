package com.mistmanager.vipvpn.engine

import android.os.SystemClock
import com.mistmanager.vipvpn.core.Settings
import java.util.concurrent.ThreadLocalRandom
import java.util.concurrent.atomic.AtomicBoolean

sealed interface HealthEvent {
    data class Latency(val ms: Long) : HealthEvent
    data class Alert(val message: String) : HealthEvent
    data class Degraded(val message: String) : HealthEvent
    data class Switched(val index: Int, val ms: Long, val link: PlanLink) : HealthEvent
}

class HealthMonitor(
    private val api: ClashApiClient,
    private val plan: ConnectionPlan,
    private val settings: Settings,
    private val ports: EnginePorts,
    private val tun: Boolean,
    private val isCancelled: () -> Boolean,
    private val clockMs: () -> Long = { SystemClock.elapsedRealtime() },
    private val isScreenInteractive: () -> Boolean = { true },
    private val onEvent: (HealthEvent) -> Unit,
) {
    private val immediateCheck = AtomicBoolean()
    private var nextCheckMs: Long = clockMs() + regularIntervalMs(isScreenInteractive())
    private var failures: Int = 0
    private var apiFailures: Int = 0
    private val splitDns: Boolean = tun && plan.separateDns(settings)
    private var dnsActive: Boolean = false
    private var dnsCheckAtMs: Long? = null

    internal val isDnsActive: Boolean get() = dnsActive

    fun nextDelayMs(): Long =
        if (immediateCheck.get()) 0L else (nextCheckMs - clockMs()).coerceAtLeast(0L)

    fun scheduleImmediateCheck() {
        immediateCheck.set(true)
    }

    // Зависание проверяем отдельно от статистики. При доступном HTTPS
    // или живом API ядра оставляем процесс и все соединения на месте.
    internal fun checkApi() {
        if (failures < 2 || isCancelled() || api.ready(ports.apiPort, ports.apiSecret)) {
            apiFailures = 0
        } else {
            apiFailures = (apiFailures + 1).coerceAtMost(Int.MAX_VALUE / 2)
        }
    }

    fun unresponsive(): Boolean = apiFailures >= 2

    internal fun hasFailedProbe(): Boolean = failures > 0

    /**
     * Проверяем A-запись хоста из настроек через сам DNS-клиент ядра.
     * Если отдельный канал не работает, DoH остаётся внутри основного VPN.
     */
    fun checkInitialDns(current: Int) {
        if (!splitDns || isCancelled()) return
        val link = plan.links[current]
        if (!ConnectionPlan.isInteractive(link)) {
            try {
                api.setDnsPath(ports.apiPort, ports.apiSecret, null)
            } catch (_: Exception) {
                // Сброс выполняется в лучшем усилии.
            }
            dnsActive = false
            dnsCheckAtMs = null
            return
        }
        val selected = try {
            api.setDnsPath(ports.apiPort, ports.apiSecret, link)
            dnsActive = true
            true
        } catch (_: Exception) {
            false
        }
        verifyDns(selected)
    }

    private fun verifyDns(selected: Boolean) {
        val ok = selected && api.checkDns(ports.apiPort, ports.apiSecret, settings)
        if (ok) {
            dnsActive = true
            dnsCheckAtMs = clockMs() + dnsIntervalMs()
        } else if (!isCancelled()) {
            val cleared = try {
                api.setDnsPath(ports.apiPort, ports.apiSecret, null)
                true
            } catch (_: Exception) {
                false
            }
            if (cleared) {
                dnsActive = false
                // Планируем повторную попытку вместо вечного отключения vip-interactive.
                dnsCheckAtMs = clockMs() + dnsIntervalMs()
            } else {
                // Не удалось вернуть DoH на основной канал — оставляем флаг активным
                // и повторяем попытку сброса после паузы.
                dnsActive = true
                dnsCheckAtMs = clockMs() + dnsIntervalMs()
            }
        }
    }

    private fun probe(link: PlanLink, timeoutMs: Int): Long? = try {
        api.probeLink(
            link = link,
            probeUrl = settings.probe,
            healthPort = ports.healthPort,
            probeToken = ports.probeToken,
            timeoutMs = timeoutMs,
            isCancelled = isCancelled,
        )
    } catch (_: Exception) {
        null
    }

    private fun candidate(current: Int): Pair<Int, Long>? {
        if (isCancelled()) return null
        val sibling = plan.primarySibling(current)
        if (sibling == null) {
            return try {
                api.choose(
                    plan = plan,
                    settings = settings,
                    ports = ports,
                    preferred = current,
                    skipCurrent = true,
                    isCancelled = isCancelled,
                )
            } catch (_: Exception) {
                null
            }
        }
        val ms = probe(plan.links[sibling], ClashApiClient.PRIMARY_PAIR_TIMEOUT_MS)
        if (ms != null && !isCancelled()) {
            return try {
                api.selectLink(ports.apiPort, ports.apiSecret, plan, sibling, previousIndex = current)
                sibling to ms
            } catch (_: Exception) {
                null
            }
        }
        // На резервный VPS переходим только при отказе, не при замедлении.
        if (isCancelled() || plan.links.size <= 2) {
            return null
        }
        return try {
            api.choose(
                plan = plan,
                settings = settings,
                ports = ports,
                preferred = 2,
                skipCurrent = false,
                isCancelled = isCancelled,
                skipIndices = setOf(current, sibling),
            )
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Выполняет проверку, если наступило запланированное время.
     * Возвращает новый (index, ms) при восстановлении связи или переключении пути.
     */
    fun poll(current: Int, force: Boolean = false): Pair<Int, Long>? {
        val requested = immediateCheck.getAndSet(false)
        if (!force && !requested && clockMs() < nextCheckMs) return null
        if (isCancelled()) return null

        val timeoutMs = if (plan.isPrimaryIndex(current)) {
            ClashApiClient.PRIMARY_PAIR_TIMEOUT_MS
        } else {
            ClashApiClient.DEFAULT_PROBE_TIMEOUT_MS
        }
        // Даже два долгих, но успешных ответа не создают второе соединение.
        val ms = probe(plan.links[current], timeoutMs)
        if (isCancelled()) return null

        var online: Pair<Int, Long>? = null
        val afterProbeMs = clockMs()
        if (ms != null) {
            val recovered = failures > 0
            failures = 0
            if (recovered) {
                online = current to ms
                onEvent(HealthEvent.Switched(current, ms, plan.links[current]))
            } else {
                onEvent(HealthEvent.Latency(ms))
            }

            val dueDns = dnsCheckAtMs
            if (online == null && dueDns != null && afterProbeMs >= dueDns) {
                if (dnsActive) {
                    verifyDns(true)
                } else {
                    checkInitialDns(current)
                }
            }
        } else {
            failures = (failures + 1).coerceAtMost(Int.MAX_VALUE / 2)
            if (failures == 1) {
                val msg = if (isScreenInteractive()) {
                    "Нет ответа HTTPS. Повторная проверка через 3 с."
                } else {
                    "Нет ответа HTTPS. Повторная проверка в фоне или при пробуждении."
                }
                onEvent(HealthEvent.Degraded(msg))
                onEvent(HealthEvent.Alert(msg))
            } else {
                val switched = candidate(current)
                if (switched != null) {
                    online = switched
                    failures = 0
                    onEvent(HealthEvent.Switched(switched.first, switched.second, plan.links[switched.first]))
                } else {
                    onEvent(HealthEvent.Degraded("Нет ответа HTTPS через VPN. Ожидание восстановления…"))
                }
            }
        }

        checkApi()
        val intervalMs = when {
            !isScreenInteractive() -> regularIntervalMs(interactive = false)
            failures == 0 -> regularIntervalMs(interactive = true)
            failures == 1 -> CONFIRM_INTERVAL_MS
            failures == 2 -> 10_000L
            failures == 3 -> 20_000L
            else -> 30_000L
        }
        nextCheckMs = clockMs() + intervalMs
        return online
    }

    companion object {
        const val CONFIRM_INTERVAL_MS = 3_000L
        internal fun regularIntervalMs(interactive: Boolean): Long =
            if (interactive) ThreadLocalRandom.current().nextLong(13_000L, 19_001L)
            else ThreadLocalRandom.current().nextLong(120_000L, 240_001L)

        private fun dnsIntervalMs(): Long = ThreadLocalRandom.current().nextLong(50_000L, 70_001L)
    }
}
