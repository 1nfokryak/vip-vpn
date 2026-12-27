package com.mistmanager.vipvpn.engine

import com.mistmanager.vipvpn.core.LogRedactor
import com.mistmanager.vipvpn.ui.VpnStatus
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean

object VpnEngineBus {
    private const val MAX_LOG_LINES = 300

    private val _status = MutableStateFlow<VpnStatus>(VpnStatus.Disconnected)
    val status: StateFlow<VpnStatus> = _status.asStateFlow()

    private val _statusText = MutableStateFlow("Отключено")
    val statusText: StateFlow<String> = _statusText.asStateFlow()

    private val _activeProfileIndex = MutableStateFlow<Int?>(null)
    val activeProfileIndex: StateFlow<Int?> = _activeProfileIndex.asStateFlow()

    private val _logs = MutableStateFlow<List<String>>(emptyList())
    val logs: StateFlow<List<String>> = _logs.asStateFlow()

    private val _profilePings = MutableStateFlow<Map<Int, Long>>(emptyMap())
    val profilePings: StateFlow<Map<Int, Long>> = _profilePings.asStateFlow()

    private val _trafficBytes = MutableStateFlow(0L to 0L)
    val trafficBytes: StateFlow<Pair<Long, Long>> = _trafficBytes.asStateFlow()
    val hasTrafficSubscribers: Boolean get() = _trafficBytes.subscriptionCount.value > 0

    private val trafficWaitLock = Object()
    private val trafficWatchScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    init {
        trafficWatchScope.launch {
            _trafficBytes.subscriptionCount.collect { count ->
                if (count > 0) {
                    notifyTrafficWaiters()
                }
            }
        }
    }

    fun notifyTrafficWaiters() {
        synchronized(trafficWaitLock) {
            trafficWaitLock.notifyAll()
        }
    }

    fun waitForTrafficSubscribers(stop: AtomicBoolean): Boolean {
        synchronized(trafficWaitLock) {
            while (!stop.get() && !hasTrafficSubscribers) {
                try {
                    trafficWaitLock.wait()
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return false
                }
            }
            return !stop.get() && hasTrafficSubscribers
        }
    }

    private val logTimeFormat = object : ThreadLocal<SimpleDateFormat>() {
        override fun initialValue() = SimpleDateFormat("HH:mm:ss", Locale.US)
    }

    fun setStatus(
        newStatus: VpnStatus,
        text: String,
        activeIndex: Int? = _activeProfileIndex.value,
    ) {
        _status.value = newStatus
        _statusText.value = LogRedactor.redact(text)
        _activeProfileIndex.value = activeIndex
    }

    fun setProfilePing(index: Int, pingMs: Long) {
        _profilePings.update { current ->
            current + (index to pingMs)
        }
    }

    fun shiftPingsAfterMove(from: Int, to: Int) {
        _profilePings.update { current ->
            if (current.isEmpty()) return@update current
            val next = HashMap<Int, Long>(current.size)
            for ((idx, ms) in current) {
                val mapped = when {
                    idx == from -> to
                    from < to && idx in (from + 1)..to -> idx - 1
                    to < from && idx in to until from -> idx + 1
                    else -> idx
                }
                next[mapped] = ms
            }
            next
        }
    }

    fun shiftPingsAfterDelete(removedIndex: Int) {
        _profilePings.update { current ->
            if (current.isEmpty()) return@update current
            val next = HashMap<Int, Long>(current.size)
            for ((idx, ms) in current) {
                when {
                    idx < removedIndex -> next[idx] = ms
                    idx > removedIndex -> next[idx - 1] = ms
                }
            }
            next
        }
        val active = _activeProfileIndex.value
        if (active != null) {
            _activeProfileIndex.value = when {
                active == removedIndex -> null
                active > removedIndex -> active - 1
                else -> active
            }
        }
    }

    fun setTraffic(downloadBytes: Long, uploadBytes: Long) {
        _trafficBytes.value = downloadBytes to uploadBytes
    }

    fun appendLog(rawLine: String) {
        val redacted = LogRedactor.redact(rawLine.trimEnd())
        if (redacted.isEmpty()) return
        val timestamp = logTimeFormat.get()?.format(Date()).orEmpty()
        val formatted = if (timestamp.isNotEmpty()) "$timestamp $redacted" else redacted
        _logs.update { current ->
            val next = ArrayList<String>((current.size + 1).coerceAtMost(MAX_LOG_LINES))
            val start = (current.size + 1 - MAX_LOG_LINES).coerceAtLeast(0)
            for (i in start until current.size) {
                next.add(current[i])
            }
            next.add(formatted)
            next
        }
    }

    fun clearLogs() {
        _logs.value = emptyList()
    }
}
