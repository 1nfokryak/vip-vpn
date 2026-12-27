package com.mistmanager.vipvpn.engine

import com.mistmanager.vipvpn.core.Settings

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
    private val clockMs: () -> Long = { System.nanoTime() / 1_000_000L },
    private val onEvent: (HealthEvent) -> Unit,
) {
    private var nextCheckMs: Long = clockMs() + REGULAR_INTERVAL_MS
    private var failures: Int = 0
    private var slow: Boolean = false
    private var compareAfterMs: Long = clockMs()
    private val splitDns: Boolean = tun && plan.separateDns(settings)
    private var dnsCheckAtMs: Long? = null

    fun nextDelayMs(): Long = (nextCheckMs - clockMs()).coerceAtLeast(0L)

    /**
     * Проверяем A-запись хоста из настроек через сам DNS-клиент ядра.
     * Если отдельный канал не работает, DoH остаётся внутри основного VPN.
     */
    fun checkInitialDns(current: Int) {
        if (splitDns && !isCancelled()) {
            val selected = try {
                api.setDnsPath(ports.apiPort, ports.apiSecret, plan.links[current])
                true
            } catch (_: Exception) {
                false
            }
            verifyDns(selected)
        }
    }

    private fun verifyDns(selected: Boolean) {
        val ok = selected && api.checkDns(ports.apiPort, ports.apiSecret, settings)
        if (ok) {
            dnsCheckAtMs = clockMs() + COOLDOWN_MS
        } else if (!isCancelled()) {
            dnsCheckAtMs = null
            try {
                api.setDnsPath(ports.apiPort, ports.apiSecret, null)
            } catch (_: Exception) {
                dnsCheckAtMs = clockMs() + CONFIRM_INTERVAL_MS
            }
        }
    }

    private fun candidate(current: Int, slowMs: Long?): Pair<Int, Long>? {
        if (!plan.sameServerGrpc()) {
            // На назначенный владельцем резерв переходим только при отказе.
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
        val nextIndex = 1 - current
        val nextLink = plan.links[nextIndex]
        val ms = try {
            api.probeLink(
                link = nextLink,
                probeUrl = settings.probe,
                healthPort = ports.healthPort,
                probeToken = ports.probeToken,
                timeoutMs = ClashApiClient.FAST_GRPC_TIMEOUT_MS,
                isCancelled = isCancelled,
            )
        } catch (_: Exception) {
            return null
        }
        if (isCancelled() || (slowMs != null && !worthSwitching(slowMs, ms))) {
            return null
        }
        return try {
            api.select(ports.apiPort, ports.apiSecret, nextLink.tag)
            nextIndex to ms
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Выполняет проверку, если наступило запланированное время.
     * Возвращает новый (index, ms) при восстановлении связи или переключении пути.
     */
    fun poll(current: Int, force: Boolean = false): Pair<Int, Long>? {
        val now = clockMs()
        if (!force && now < nextCheckMs) return null
        if (isCancelled()) return null

        val grpc = plan.sameServerGrpc()
        val timeoutMs = if (grpc) ClashApiClient.FAST_GRPC_TIMEOUT_MS else ClashApiClient.DEFAULT_PROBE_TIMEOUT_MS
        val ms = try {
            api.probeLink(
                link = plan.links[current],
                probeUrl = settings.probe,
                healthPort = ports.healthPort,
                probeToken = ports.probeToken,
                timeoutMs = timeoutMs,
                isCancelled = isCancelled,
            )
        } catch (_: Exception) {
            null
        }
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

            val isSlow = grpc && ms >= SLOW_MS && afterProbeMs >= compareAfterMs
            if (isSlow && slow) {
                val switched = candidate(current, ms)
                if (switched != null) {
                    online = switched
                    onEvent(HealthEvent.Switched(switched.first, switched.second, plan.links[switched.first]))
                }
                compareAfterMs = afterProbeMs + COOLDOWN_MS
                slow = false
            } else {
                slow = isSlow
            }

            val dueDns = dnsCheckAtMs
            if (online == null && dueDns != null && afterProbeMs >= dueDns) {
                verifyDns(true)
            }
        } else {
            slow = false
            failures = (failures + 1).coerceAtMost(Int.MAX_VALUE / 2)
            if (failures == 1) {
                val msg = "Нет ответа HTTPS. Повторная проверка через 3 с."
                onEvent(HealthEvent.Degraded(msg))
                onEvent(HealthEvent.Alert(msg))
            } else {
                val switched = candidate(current, null)
                if (switched != null) {
                    online = switched
                    failures = 0
                    compareAfterMs = afterProbeMs + COOLDOWN_MS
                    onEvent(HealthEvent.Switched(switched.first, switched.second, plan.links[switched.first]))
                } else {
                    onEvent(HealthEvent.Degraded("Нет ответа HTTPS через VPN. Ожидание восстановления…"))
                }
            }
        }

        val intervalMs = when {
            failures == 0 && slow -> CONFIRM_INTERVAL_MS
            failures == 0 -> REGULAR_INTERVAL_MS
            failures == 1 -> CONFIRM_INTERVAL_MS
            failures == 2 -> 10_000L
            failures == 3 -> 20_000L
            else -> 30_000L
        }
        nextCheckMs = clockMs() + intervalMs
        return online
    }

    companion object {
        // Exact values matching src/engine/health.rs
        const val REGULAR_INTERVAL_MS = 15_000L
        const val CONFIRM_INTERVAL_MS = 3_000L
        const val COOLDOWN_MS = 60_000L
        const val SLOW_MS = 1_200L

        fun worthSwitching(oldMs: Long, newMs: Long): Boolean =
            newMs < SLOW_MS && newMs <= oldMs / 2
    }
}
