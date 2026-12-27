package com.mistmanager.vipvpn.engine

import android.Manifest
import android.app.AppOpsManager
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

    fun start() {
        synchronized(stateLock) {
            if (running) return
            running = true

            val powerManager = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
            isInteractive = runCatching { powerManager?.isInteractive ?: true }.getOrDefault(true)
            lastEventTs = (System.currentTimeMillis() - INITIAL_LOOKBACK_MS).coerceAtLeast(0L)

            val receiver = object : BroadcastReceiver() {
                override fun onReceive(ctx: Context?, intent: Intent?) {
                    when (intent?.action) {
                        Intent.ACTION_SCREEN_OFF -> isInteractive = false
                        Intent.ACTION_SCREEN_ON -> {
                            isInteractive = true
                            synchronized(screenLock) {
                                screenLock.notifyAll()
                            }
                        }
                    }
                }
            }
            val filter = IntentFilter().apply {
                addAction(Intent.ACTION_SCREEN_OFF)
                addAction(Intent.ACTION_SCREEN_ON)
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
        }.getOrNull() ?: return
        val event = UsageEvents.Event()

        while (running) {
            if (!isInteractive) {
                val interruptedWhileStopped = synchronized(screenLock) {
                    if (running && !isInteractive) {
                        try {
                            screenLock.wait(IDLE_SCREEN_OFF_WAIT_MS)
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

            pollOnce(usageStats, event)

            try {
                Thread.sleep(POLL_INTERVAL_MS)
            } catch (_: InterruptedException) {
                if (!running) break
            }
        }
    }

    private fun pollOnce(usageStats: UsageStatsManager, event: UsageEvents.Event) {
        val now = System.currentTimeMillis()
        if (now < lastEventTs) {
            lastEventTs = (now - INITIAL_LOOKBACK_MS).coerceAtLeast(0L)
        }

        var latestPkg: String? = null
        var maxTs = lastEventTs

        runCatching {
            val events = usageStats.queryEvents(lastEventTs, now) ?: return@runCatching
            while (events.hasNextEvent()) {
                events.getNextEvent(event)
                val ts = event.timeStamp
                if (ts <= lastEventTs) continue
                if (!isForegroundEvent(event.eventType)) continue
                val pkg = event.packageName
                if (pkg.isNullOrBlank()) continue
                if (ts >= maxTs) {
                    maxTs = ts
                    latestPkg = pkg
                }
            }
        }

        if (maxTs > lastEventTs) {
            lastEventTs = maxTs
        }

        if (!running) return
        val pkg = latestPkg
        if (pkg != null) {
            onForegroundPackage(pkg, now)
        }
        if (!running) return
        onTick(now)
    }

    private fun isForegroundEvent(eventType: Int): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            eventType == UsageEvents.Event.ACTIVITY_RESUMED
        } else {
            @Suppress("DEPRECATION")
            eventType == UsageEvents.Event.MOVE_TO_FOREGROUND
        }

    companion object {
        private const val POLL_INTERVAL_MS = 450L
        private const val INITIAL_LOOKBACK_MS = 3_000L
        private const val IDLE_SCREEN_OFF_WAIT_MS = 2_000L
    }
}
