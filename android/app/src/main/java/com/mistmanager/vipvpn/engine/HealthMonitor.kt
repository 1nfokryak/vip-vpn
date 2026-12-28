package com.mistmanager.vipvpn.engine

import android.os.SystemClock
import com.mistmanager.vipvpn.core.Settings
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

sealed interface HealthEvent {
    data class Latency(val ms: Long) : HealthEvent
    data class Alert(val message: String) : HealthEvent
    data class Degraded(val message: String) : HealthEvent
    data class Switched(val index: Int, val ms: Long, val link: PlanLink) : HealthEvent
}

class PendingProbe internal constructor(
    private val queue: LinkedBlockingQueue<Result<Long>>,
    private val startedMs: Long,
    private val timeoutMs: Long,
    private val clockMs: () -> Long,
) {
    fun waitResult(isCancelled: () -> Boolean): Long? {
        while (!isCancelled()) {
            val elapsed = (clockMs() - startedMs).coerceAtLeast(0L)
            val left = timeoutMs - elapsed
            if (left <= 0L) return null
            val slice = left.coerceAtMost(WAIT_SLICE_MS)
            val item = try {
                queue.poll(slice, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return null
            }
            if (item != null) return item.getOrNull()
        }
        return null
    }

    fun waitWith(
        isCancelled: () -> Boolean,
        afterMs: Long,
        onSlow: () -> Unit,
    ): Long? {
        var triggered = false
        while (!isCancelled()) {
            val elapsed = (clockMs() - startedMs).coerceAtLeast(0L)
            if (!triggered && elapsed >= afterMs) {
                triggered = true
                onSlow()
            }
            val left = timeoutMs - elapsed
            if (left <= 0L) return null
            val targetWait = if (!triggered) {
                (afterMs - elapsed).coerceAtLeast(0L).coerceAtMost(left)
            } else {
                left
            }
            val slice = targetWait.coerceAtMost(WAIT_SLICE_MS)
            val item = try {
                queue.poll(slice, TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return null
            }
            if (item != null) return item.getOrNull()
        }
        return null
    }

    private companion object {
        const val WAIT_SLICE_MS = 100L
    }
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
    @Volatile
    private var nextCheckMs: Long = clockMs() + REGULAR_INTERVAL_MS
    private var failures: Int = 0
    private var apiFailures: Int = 0
    private var slow: Boolean = false
    private var compareAfterMs: Long = clockMs()
    private val splitDns: Boolean = tun && plan.separateDns(settings)
    private var dnsActive: Boolean = false
    private var dnsCheckAtMs: Long? = null

    internal val isDnsActive: Boolean get() = dnsActive

    fun nextDelayMs(): Long = (nextCheckMs - clockMs()).coerceAtLeast(0L)

    fun scheduleImmediateCheck() {
        nextCheckMs = clockMs()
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
            dnsCheckAtMs = clockMs() + COOLDOWN_MS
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
                dnsCheckAtMs = clockMs() + COOLDOWN_MS
            } else {
                // Не удалось вернуть DoH на основной канал — оставляем флаг активным
                // и повторяем попытку сброса после паузы.
                dnsActive = true
                dnsCheckAtMs = clockMs() + COOLDOWN_MS
            }
        }
    }

    private fun startProbe(link: PlanLink, timeoutMs: Int): PendingProbe {
        val queue = LinkedBlockingQueue<Result<Long>>(1)
        val started = clockMs()
        Thread({
            val res = try {
                Result.success(
                    api.probeLink(
                        link = link,
                        probeUrl = settings.probe,
                        healthPort = ports.healthPort,
                        probeToken = ports.probeToken,
                        timeoutMs = timeoutMs,
                        isCancelled = isCancelled,
                    ),
                )
            } catch (e: Exception) {
                Result.failure(e)
            }
            queue.offer(res)
        }, "vip-health-probe").apply {
            isDaemon = true
            start()
        }
        return PendingProbe(queue, started, timeoutMs.toLong(), clockMs)
    }

    private fun candidate(
        current: Int,
        slowMs: Long?,
        pending: PendingProbe? = null,
    ): Pair<Int, Long>? {
        val sibling = plan.primarySibling(current)
        if (sibling == null) {
            // На назначенный владельцем резерв переходим только при отказе.
            if (slowMs != null || isCancelled()) return null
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
        val nextLink = plan.links[sibling]
        val ms = (pending ?: startProbe(nextLink, ClashApiClient.FAST_GRPC_TIMEOUT_MS))
            .waitResult(isCancelled)
        if (ms != null && !isCancelled()) {
            if (slowMs != null && !worthSwitching(slowMs, ms)) {
                return null
            }
            return try {
                api.selectLink(ports.apiPort, ports.apiSecret, plan, sibling, previousIndex = current)
                sibling to ms
            } catch (_: Exception) {
                null
            }
        }
        // На резервный VPS переходим только при отказе, не при замедлении.
        if (slowMs != null || isCancelled() || plan.links.size <= 2) {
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
        val now = clockMs()
        if (!force && now < nextCheckMs) return null
        if (isCancelled()) return null

        val onPrimaryGrpc = plan.isPrimaryGrpcIndex(current)
        val timeoutMs = if (onPrimaryGrpc) ClashApiClient.FAST_GRPC_TIMEOUT_MS else ClashApiClient.DEFAULT_PROBE_TIMEOUT_MS
        var pending: PendingProbe? = null
        val ms = if (onPrimaryGrpc && (slow || failures > 0)) {
            // Только при повторной затяжной проверке: пока ждём основной путь,
            // лениво запускаем параллельный замер второго соединения с тем же сервером.
            val sibling = plan.primarySibling(current)!!
            val active = startProbe(plan.links[current], timeoutMs)
            active.waitWith(isCancelled, SLOW_MS) {
                pending = startProbe(plan.links[sibling], timeoutMs)
            }
        } else {
            try {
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

            val isSlow = onPrimaryGrpc && ms >= SLOW_MS && afterProbeMs >= compareAfterMs
            if (isSlow && slow) {
                val switched = candidate(current, ms, pending)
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
                if (dnsActive) {
                    verifyDns(true)
                } else {
                    checkInitialDns(current)
                }
            }
        } else {
            slow = false
            failures = (failures + 1).coerceAtMost(Int.MAX_VALUE / 2)
            if (failures == 1) {
                val msg = "Нет ответа HTTPS. Повторная проверка через 3 с."
                onEvent(HealthEvent.Degraded(msg))
                onEvent(HealthEvent.Alert(msg))
            } else {
                val switched = candidate(current, null, pending)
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

        checkApi()
        val intervalMs = when {
            failures == 0 && slow -> CONFIRM_INTERVAL_MS
            failures == 0 && !isScreenInteractive() -> SCREEN_OFF_INTERVAL_MS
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
        const val SCREEN_OFF_INTERVAL_MS = 300_000L
        const val CONFIRM_INTERVAL_MS = 3_000L
        const val COOLDOWN_MS = 60_000L
        const val SLOW_MS = 1_200L

        fun worthSwitching(oldMs: Long, newMs: Long): Boolean =
            newMs < SLOW_MS && newMs <= oldMs / 2
    }
}
