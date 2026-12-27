package com.mistmanager.vipvpn.engine

import android.Manifest
import android.app.AppOpsManager
import android.app.KeyguardManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock

object UsageAccess {
    fun hasPermission(context: Context): Boolean = runCatching {
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager
            ?: return@runCatching false
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            appOps.unsafeCheckOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                context.packageName,
            )
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                context.packageName,
            )
        }
        if (mode == AppOpsManager.MODE_DEFAULT) {
            context.checkCallingOrSelfPermission(Manifest.permission.PACKAGE_USAGE_STATS) ==
                PackageManager.PERMISSION_GRANTED
        } else {
            mode == AppOpsManager.MODE_ALLOWED
        }
    }.getOrDefault(false)
}

/**
 * Polls UsageStatsManager.queryEvents for foreground app transitions while screen is interactive.
 * Uses PACKAGE_USAGE_STATS instead of AccessibilityService so banking apps remain unaffected.
 */
class UsageStatsMonitor(
    private val context: Context,
    private val onForegroundPackage: (String, Long) -> Unit,
    private val onTick: (Long) -> Unit,
    private val isOverlay: (String) -> Boolean,
    private val isAutoPaused: () -> Boolean = { false },
    private val onAccessLost: () -> Unit,
    private val onScreenOff: () -> Unit = {},
    private val onScreenUnlocked: () -> Unit = {},
) {
    private val stateLock = Any()
    private val screenLock = Object()

    @Volatile
    private var running = false

    @Volatile
    private var isInteractive = true

    private var workerThread: Thread? = null
    private var screenReceiver: BroadcastReceiver? = null
    private var lastEventTs = 0L
    private var lastPollTs = 0L
    private var initialPoll = true
    private val seenAtLastTs = HashSet<String>()

    private fun isKeyguardLocked(): Boolean = runCatching {
        context.getSystemService(KeyguardManager::class.java)?.isKeyguardLocked ?: false
    }.getOrDefault(false)

    private fun wakeMonitorUnlocked() {
        isInteractive = true
        synchronized(stateLock) {
            val minTs = (System.currentTimeMillis() - MAX_LOOKBACK_MS).coerceAtLeast(0L)
            if (lastEventTs < minTs) {
                lastEventTs = minTs
                seenAtLastTs.clear()
            }
        }
        synchronized(screenLock) {
            screenLock.notifyAll()
        }
        onScreenUnlocked()
    }

    fun start() {
        synchronized(stateLock) {
            if (running) return
            running = true

            val powerManager = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
            isInteractive = runCatching { powerManager?.isInteractive ?: true }.getOrDefault(true) &&
                !isKeyguardLocked()
            lastEventTs = (System.currentTimeMillis() - START_LOOKBACK_MS).coerceAtLeast(0L)
            lastPollTs = 0L
            initialPoll = true
            seenAtLastTs.clear()

            val receiver = object : BroadcastReceiver() {
                override fun onReceive(ctx: Context?, intent: Intent?) {
                    when (intent?.action) {
                        Intent.ACTION_SCREEN_OFF -> {
                            isInteractive = false
                            onScreenOff()
                        }
                        Intent.ACTION_SCREEN_ON -> {
                            // Не опрашиваем приложения и не снимаем паузу, пока экран на блокировке.
                            if (!isKeyguardLocked()) {
                                wakeMonitorUnlocked()
                            }
                        }
                        Intent.ACTION_USER_PRESENT -> wakeMonitorUnlocked()
                    }
                }
            }
            val filter = IntentFilter().apply {
                addAction(Intent.ACTION_SCREEN_OFF)
                addAction(Intent.ACTION_SCREEN_ON)
                addAction(Intent.ACTION_USER_PRESENT)
            }
            val registered = runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    context.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
                } else {
                    context.registerReceiver(receiver, filter)
                }
                true
            }.getOrDefault(false)
            screenReceiver = if (registered) receiver else null

            val thread = Thread({ runLoop() }, "vip-usage-monitor").apply {
                isDaemon = true
            }
            workerThread = thread
            thread.start()
        }
    }

    fun stop() {
        val threadToStop: Thread?
        val receiverToUnregister: BroadcastReceiver?
        synchronized(stateLock) {
            if (!running && workerThread == null && screenReceiver == null) return
            running = false
            threadToStop = workerThread
            workerThread = null
            receiverToUnregister = screenReceiver
            screenReceiver = null
        }
        if (receiverToUnregister != null) {
            runCatching { context.unregisterReceiver(receiverToUnregister) }
        }
        synchronized(screenLock) {
            screenLock.notifyAll()
        }
        threadToStop?.interrupt()
    }

    private fun runLoop() {
        val usageStats = runCatching {
            context.getSystemService(Context.USAGE_STATS_SERVICE) as? UsageStatsManager
        }.getOrNull() ?: return onAccessLost()
        val event = UsageEvents.Event()
        var nextAccessCheck = 0L

        while (running) {
            if (!isInteractive) {
                val interruptedWhileStopped = synchronized(screenLock) {
                    if (running && !isInteractive) {
                        try {
                            screenLock.wait()
                            false
                        } catch (_: InterruptedException) {
                            !running
                        }
                    } else {
                        false
                    }
                }
                if (interruptedWhileStopped) break
                continue
            }

            val elapsed = SystemClock.elapsedRealtime()
            if (elapsed >= nextAccessCheck) {
                if (!UsageAccess.hasPermission(context)) return onAccessLost()
                nextAccessCheck = elapsed + ACCESS_CHECK_INTERVAL_MS
            }
            pollOnce(usageStats, event)

            val pollDelayMs = if (isAutoPaused()) PAUSED_POLL_INTERVAL_MS else POLL_INTERVAL_MS
            try {
                Thread.sleep(pollDelayMs)
            } catch (_: InterruptedException) {
                if (!running) break
            }
        }
    }

    private fun pollOnce(usageStats: UsageStatsManager, event: UsageEvents.Event) {
        val now = System.currentTimeMillis()
        val maxLookback = if (initialPoll) START_LOOKBACK_MS else MAX_LOOKBACK_MS
        initialPoll = false

        var prevTs: Long
        var from: Long
        synchronized(stateLock) {
            if (now < lastPollTs) {
                lastEventTs = (now - OVERLAP_MS).coerceAtLeast(0L)
                lastPollTs = 0L
                seenAtLastTs.clear()
            }
            val floor = (now - maxLookback).coerceAtLeast(0L)
            prevTs = maxOf(lastEventTs, floor)
            val overlapFrom = if (lastPollTs > 0L) (lastPollTs - OVERLAP_MS).coerceAtLeast(0L) else prevTs
            from = maxOf(floor, minOf(prevTs, overlapFrom))
        }

        var latestPkg: String? = null
        var maxTs = prevTs
        val maxTsPackages = HashSet<String>(4)

        runCatching {
            val events = usageStats.queryEvents(from, now) ?: return@runCatching
            while (events.hasNextEvent()) {
                events.getNextEvent(event)
                val ts = event.timeStamp
                if (ts < prevTs) continue
                if (!isForegroundEvent(event.eventType)) continue
                val pkg = event.packageName
                if (pkg.isNullOrBlank() || isOverlay(pkg)) continue
                if (ts == prevTs && pkg in seenAtLastTs) continue
                if (ts > maxTs) {
                    maxTs = ts
                    maxTsPackages.clear()
                    maxTsPackages.add(pkg)
                    latestPkg = pkg
                } else if (ts == maxTs) {
                    maxTsPackages.add(pkg)
                    latestPkg = pkg
                }
            }
            synchronized(stateLock) {
                lastPollTs = now
                if (maxTs > lastEventTs) {
                    lastEventTs = maxTs
                    seenAtLastTs.clear()
                    seenAtLastTs.addAll(maxTsPackages)
                } else if (maxTs == lastEventTs && maxTsPackages.isNotEmpty()) {
                    seenAtLastTs.addAll(maxTsPackages)
                }
            }
        }

        if (!running) return
        val elapsed = SystemClock.elapsedRealtime()
        val pkg = latestPkg
        if (pkg != null) {
            onForegroundPackage(pkg, elapsed)
        }
        if (!running) return
        onTick(elapsed)
    }

    private fun isForegroundEvent(eventType: Int): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            eventType == UsageEvents.Event.ACTIVITY_RESUMED
        } else {
            @Suppress("DEPRECATION")
            eventType == UsageEvents.Event.MOVE_TO_FOREGROUND
        }

    companion object {
        private const val POLL_INTERVAL_MS = 1_000L
        private const val PAUSED_POLL_INTERVAL_MS = 500L
        private const val ACCESS_CHECK_INTERVAL_MS = 15_000L
        private const val OVERLAP_MS = 3_000L
        private const val MAX_LOOKBACK_MS = 15_000L
        private const val START_LOOKBACK_MS = 2_000L
    }
}
