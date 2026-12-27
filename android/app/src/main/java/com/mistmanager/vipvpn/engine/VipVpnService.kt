package com.mistmanager.vipvpn.engine

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import androidx.core.app.NotificationCompat
import com.mistmanager.vipvpn.MainActivity
import com.mistmanager.vipvpn.R
import com.mistmanager.vipvpn.VipVpnApp
import com.mistmanager.vipvpn.core.AppState
import com.mistmanager.vipvpn.core.AutoPauseDecision
import com.mistmanager.vipvpn.core.AutoPauseMode
import com.mistmanager.vipvpn.core.AutoPauseStateMachine
import com.mistmanager.vipvpn.core.Profile
import com.mistmanager.vipvpn.core.ProfileParser
import com.mistmanager.vipvpn.core.Settings
import com.mistmanager.vipvpn.core.VpnMode
import com.mistmanager.vipvpn.ui.VpnStatus
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.SetupOptions
import java.io.File
import java.net.ServerSocket
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

class VipVpnService : VpnService() {
    private val workerRef = AtomicReference<WorkerSession?>(null)
    private val apiClient = ClashApiClient()
    private val lock = Any()
    private val autoPauseLock = Any()
    private val autoPauseSm = AutoPauseStateMachine()

    @Volatile
    private var usageMonitor: UsageStatsMonitor? = null

    @Volatile
    private var pausedProfileIndex: Int? = null

    @Volatile
    private var currentProfileIndex: Int? = null

    @Volatile
    private var cachedAutoPausePackages: Set<String> = emptySet()

    @Volatile
    private var activeProfileName: String = ""

    override fun onCreate() {
        super.onCreate()
        ensureLibboxSetup(this)
        createNotificationChannel(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn(userInitiated = true)
                return START_NOT_STICKY
            }
            ACTION_RESUME_NOW -> {
                synchronized(autoPauseLock) {
                    autoPauseSm.onManualResume()
                }
                startForegroundSafe("Подключение…")
                startVpn(pausedProfileIndex ?: currentProfileIndex)
                return START_STICKY
            }
            ACTION_RELOAD_AUTOPAUSE -> {
                val state = runCatching { loadAppState() }.getOrNull()
                if (state != null) {
                    configureAutoPauseMonitor(state.settings)
                }
                val isActiveOrPaused = workerRef.get() != null ||
                    VpnEngineBus.status.value is VpnStatus.Paused
                if (!isActiveOrPaused) {
                    stopSelf()
                    return START_NOT_STICKY
                }
                return START_STICKY
            }
            ACTION_TEST_PROFILE -> {
                val index = intent.getIntExtra(EXTRA_PROFILE_INDEX, -1)
                if (index >= 0) {
                    runProfileTest(index)
                }
                return START_NOT_STICKY
            }
            ACTION_START, null -> {
                // intent == null handles Android Always-On VPN restart automatically.
                synchronized(autoPauseLock) {
                    autoPauseSm.onManualResume()
                }
                val requestedIndex = intent?.getIntExtra(EXTRA_PROFILE_INDEX, -1) ?: -1
                startForegroundSafe("Подключение…")
                startVpn(requestedIndex.takeIf { it >= 0 })
                return START_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    override fun onRevoke() {
        VpnEngineBus.appendLog("Android отозвал разрешение VPN.")
        stopVpn(userInitiated = false)
        super.onRevoke()
    }

    override fun onDestroy() {
        stopAutoPauseMonitor()
        synchronized(autoPauseLock) {
            autoPauseSm.onManualStop()
        }
        stopWorker()
        super.onDestroy()
    }

    private fun startForegroundSafe(statusText: String) {
        val notification = buildNotification(statusText)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun updateNotification(statusText: String) {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        manager.notify(NOTIFICATION_ID, buildNotification(statusText))
    }

    private fun updatePausedNotification(appLabel: String) {
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        manager.notify(NOTIFICATION_ID, buildPausedNotification(appLabel))
    }

    private fun buildPausedNotification(appLabel: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPending = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val resumePending = PendingIntent.getService(
            this,
            2,
            resumeIntent(this),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val stopPending = PendingIntent.getService(
            this,
            1,
            stopIntent(this),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_vip)
            .setContentTitle("${getString(R.string.app_name)} — на паузе")
            .setContentText("Открыто «$appLabel». Включится при выходе.")
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setContentIntent(openPending)
            .addAction(0, "Включить", resumePending)
            .addAction(0, getString(R.string.vpn_action_disconnect), stopPending)
            .build()
    }

    private fun buildNotification(statusText: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPending = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val stopIntent = Intent(this, VipVpnService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPending = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val title = if (activeProfileName.isNotEmpty()) {
            "${getString(R.string.app_name)} — $activeProfileName"
        } else {
            getString(R.string.app_name)
        }

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_vip)
            .setContentTitle(title)
            .setContentText(statusText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setContentIntent(openPending)
            .addAction(0, getString(R.string.vpn_action_disconnect), stopPending)
            .build()
    }

    private fun loadAppState(): AppState {
        val app = application as? VipVpnApp
        return app?.store?.loadState() ?: AppState()
    }

    private fun startVpn(requestedIndex: Int?) {
        val state = try {
            loadAppState()
        } catch (e: Exception) {
            failStart("Не удалось прочитать сохранённые профили.")
            return
        }

        val profileIndex = requestedIndex ?: state.selected
        val profile = state.profiles.getOrNull(profileIndex)
        if (profile == null) {
            failStart("Нет выбранного профиля для подключения.")
            return
        }

        val settings = state.settings
        val useTun = settings.mode.effectiveAndroidMode() == VpnMode.Tun
        val reserveProfile = state.reserveProfile()?.takeIf { it.key != profile.key }

        currentProfileIndex = profileIndex
        pausedProfileIndex = null
        configureAutoPauseMonitor(settings)

        stopWorker()
        activeProfileName = profile.name
        updateNotification("Подготовка подключения…")
        VpnEngineBus.setStatus(VpnStatus.Connecting("Подключение…"), "Подключение…", profileIndex)
        VpnEngineBus.appendLog("Запуск профиля «${profile.name}» (${if (useTun) "TUN" else "локальный прокси"})…")

        synchronized(autoPauseLock) {
            autoPauseSm.onVpnConnected()
        }

        val cancelled = AtomicBoolean(false)
        val session = WorkerSession(cancelled)
        synchronized(lock) {
            workerRef.set(session)
        }

        val thread = Thread({
            runVpnWorker(
                session = session,
                profileIndex = profileIndex,
                profile = profile,
                reserveProfile = reserveProfile,
                settings = settings,
                tun = useTun,
            )
        }, "vip-vpn-worker").apply { isDaemon = true }
        session.thread = thread
        thread.start()
    }

    private fun runVpnWorker(
        session: WorkerSession,
        profileIndex: Int,
        profile: Profile,
        reserveProfile: Profile?,
        settings: Settings,
        tun: Boolean,
    ) {
        var platform: AndroidPlatformInterface? = null
        var server: CommandServer? = null
        try {
            settings.validate()
            val primaryEndpoint = ProfileParser.parse(profile.key)
            primaryEndpoint.checkSecurity(settings.strict)
            val reserveEndpoint = reserveProfile?.let {
                ProfileParser.parse(it.key).also { ep -> ep.checkSecurity(settings.strict) }
            }

            val plan = ConnectionPlan.build(primaryEndpoint, reserveEndpoint, settings)
            val ports = allocatePorts(settings.port)
            val configJson = ConfigPlanner.buildConfig(plan, settings, tun, ports).toString()

            if (session.cancelled.get()) return
            VpnEngineBus.appendLog("Запуск ядра sing-box…")

            val p = AndroidPlatformInterface(
                context = applicationContext,
                vpnService = if (tun) this else null,
            )
            platform = p
            val handler = VipCommandServerHandler(
                onStopRequested = { stopVpn(userInitiated = false) },
            )
            val cs = Libbox.newCommandServer(handler, p)
            server = cs
            session.server = cs
            session.platform = p

            cs.start()
            cs.startOrReloadService(configJson, OverrideOptions())

            if (session.cancelled.get()) return
            waitForApiReady(ports, session.cancelled)
            if (session.cancelled.get()) return

            VpnEngineBus.setStatus(
                VpnStatus.Connecting("Проверка HTTPS через VPN…"),
                "Проверка HTTPS через VPN…",
                profileIndex,
            )
            updateNotification("Проверка HTTPS через VPN…")

            val (initialIdx, initialMs) = apiClient.choose(
                plan = plan,
                settings = settings,
                ports = ports,
                preferred = 0,
                skipCurrent = false,
                isCancelled = { session.cancelled.get() },
            )
            if (session.cancelled.get()) return

            var currentIdx = initialIdx
            val initialLink = plan.links[currentIdx]
            if (session.cancelled.get()) return
            publishConnected(profileIndex, initialMs, initialLink)
            synchronized(autoPauseLock) {
                if (!session.cancelled.get()) {
                    autoPauseSm.onVpnConnected()
                }
            }

            val monitor = HealthMonitor(
                api = apiClient,
                plan = plan,
                settings = settings,
                ports = ports,
                tun = tun,
                isCancelled = { session.cancelled.get() },
            ) { event ->
                when (event) {
                    is HealthEvent.Latency -> {
                        val curLink = plan.links[currentIdx]
                        publishConnected(profileIndex, event.ms, curLink, log = false)
                    }
                    is HealthEvent.Alert -> {
                        VpnEngineBus.appendLog(event.message)
                    }
                    is HealthEvent.Degraded -> {
                        VpnEngineBus.setStatus(
                            VpnStatus.Degraded(event.message),
                            event.message,
                            profileIndex,
                        )
                        updateNotification(event.message)
                    }
                    is HealthEvent.Switched -> {
                        currentIdx = event.index
                        publishConnected(profileIndex, event.ms, event.link, log = true)
                    }
                }
            }
            monitor.checkInitialDns(currentIdx)

            while (!session.cancelled.get()) {
                val switched = monitor.poll(currentIdx)
                if (switched != null) {
                    currentIdx = switched.first
                }
                apiClient.stats(ports.apiPort, ports.apiSecret)?.let { (down, up) ->
                    VpnEngineBus.setTraffic(down, up)
                }
                val sleepMs = monitor.nextDelayMs().coerceIn(250L, 1_000L)
                try {
                    Thread.sleep(sleepMs)
                } catch (_: InterruptedException) {
                    break
                }
            }
        } catch (e: Exception) {
            if (!session.cancelled.get()) {
                val msg = e.message?.takeIf { it.isNotBlank() }
                    ?: "Ошибка запуска VPN."
                VpnEngineBus.appendLog("Ошибка: $msg")
                VpnEngineBus.setStatus(VpnStatus.Error(msg), msg, null)
            }
        } finally {
            closeSessionOnce(session, server, platform)
            synchronized(lock) {
                if (workerRef.get() === session) {
                    workerRef.set(null)
                }
            }
            if (!session.cancelled.get()) {
                stopAutoPauseMonitor()
                synchronized(autoPauseLock) {
                    autoPauseSm.onManualStop()
                }
                pausedProfileIndex = null
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
    }

    private fun publishConnected(
        profileIndex: Int,
        ms: Long,
        link: PlanLink,
        log: Boolean = true,
    ) {
        val statusText = buildString {
            append(if (link.reserve) "Подключено (резерв)" else "Подключено")
            append(" · ")
            append(ms)
            append(" мс")
        }
        VpnEngineBus.setProfilePing(profileIndex, ms)
        VpnEngineBus.setStatus(
            VpnStatus.Connected(
                pingMs = ms,
                activeIsReserve = link.reserve,
                activeNote = link.retryNote,
            ),
            statusText,
            profileIndex,
        )
        updateNotification(statusText)
        if (log) {
            VpnEngineBus.appendLog(statusText)
            link.retryNote?.let { VpnEngineBus.appendLog(it) }
        }
    }

    private fun runProfileTest(index: Int) {
        val state = try {
            loadAppState()
        } catch (_: Exception) {
            return
        }
        val profile = state.profiles.getOrNull(index) ?: return
        Thread({
            try {
                val ms = testProfileStandalone(applicationContext, profile, state.settings)
                VpnEngineBus.setProfilePing(index, ms)
                VpnEngineBus.appendLog("Проверка «${profile.name}»: $ms мс (HTTPS OK).")
            } catch (e: Exception) {
                val msg = e.message ?: "нет ответа HTTPS."
                VpnEngineBus.appendLog("Проверка «${profile.name}»: $msg")
            }
        }, "vip-profile-test").apply { isDaemon = true }.start()
    }

    private fun failStart(message: String) {
        VpnEngineBus.appendLog("Ошибка: $message")
        VpnEngineBus.setStatus(VpnStatus.Error(message), message, null)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun stopVpn(userInitiated: Boolean) {
        stopAutoPauseMonitor()
        synchronized(autoPauseLock) {
            autoPauseSm.onManualStop()
        }
        pausedProfileIndex = null
        stopWorker()
        if (userInitiated) {
            VpnEngineBus.appendLog("Отключено пользователем.")
        }
        VpnEngineBus.setTraffic(0L, 0L)
        VpnEngineBus.setStatus(VpnStatus.Disconnected, "Отключено", null)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun configureAutoPauseMonitor(settings: Settings) {
        if (settings.autoPause &&
            settings.autoPausePackages.isNotEmpty() &&
            UsageAccess.hasPermission(this)
        ) {
            cachedAutoPausePackages = settings.autoPausePackages.toSet()
            startAutoPauseMonitorIfNeeded()
        } else {
            cachedAutoPausePackages = emptySet()
            stopAutoPauseMonitor()
        }
    }

    private fun startAutoPauseMonitorIfNeeded() {
        synchronized(autoPauseLock) {
            if (usageMonitor != null) return
            val monitor = UsageStatsMonitor(
                context = applicationContext,
                onForegroundPackage = { pkg, nowMs ->
                    val decision = synchronized(autoPauseLock) {
                        val packages = cachedAutoPausePackages
                        if (packages.isEmpty()) {
                            AutoPauseDecision.None
                        } else {
                            autoPauseSm.onForegroundPackage(pkg, packages, nowMs)
                        }
                    }
                    if (decision !== AutoPauseDecision.None) {
                        handleAutoPauseDecision(decision)
                    }
                },
                onTick = { nowMs ->
                    val decision = synchronized(autoPauseLock) {
                        autoPauseSm.onTick(nowMs)
                    }
                    if (decision !== AutoPauseDecision.None) {
                        handleAutoPauseDecision(decision)
                    }
                },
            )
            usageMonitor = monitor
            monitor.start()
        }
    }

    private fun stopAutoPauseMonitor() {
        val monitor = synchronized(autoPauseLock) {
            val current = usageMonitor
            usageMonitor = null
            current
        }
        monitor?.stop()
    }

    private fun handleAutoPauseDecision(decision: AutoPauseDecision) {
        when (decision) {
            AutoPauseDecision.None -> Unit
            is AutoPauseDecision.Pause -> {
                val stillPaused = synchronized(autoPauseLock) {
                    autoPauseSm.mode == AutoPauseMode.AutoPaused
                }
                if (!stillPaused) return
                val pkg = decision.triggerPackage
                val label = resolveAppLabel(pkg)
                VpnEngineBus.appendLog("Автопауза: открыто «$label», VPN отключён.")
                pausedProfileIndex = currentProfileIndex
                // Tears down CommandServer and tun0 completely so the Android VPN key icon disappears.
                // Foreground service stays alive to detect exit from the paused app.
                stopWorker()
                VpnEngineBus.setTraffic(0L, 0L)
                VpnEngineBus.setStatus(
                    VpnStatus.Paused(pkg, label),
                    "Пауза · $label",
                    pausedProfileIndex,
                )
                updatePausedNotification(label)
            }
            AutoPauseDecision.Resume -> {
                val shouldResume = synchronized(autoPauseLock) {
                    autoPauseSm.mode == AutoPauseMode.ActiveVpn
                }
                if (!shouldResume) return
                VpnEngineBus.appendLog("Выход из приложения — включаем VPN обратно…")
                startForegroundSafe("Подключение…")
                startVpn(pausedProfileIndex ?: currentProfileIndex)
            }
        }
    }

    private fun resolveAppLabel(packageName: String): String = runCatching {
        val appInfo = packageManager.getApplicationInfo(packageName, 0)
        packageManager.getApplicationLabel(appInfo).toString().ifBlank { packageName }
    }.getOrDefault(packageName)

    private fun stopWorker() {
        val current = synchronized(lock) {
            workerRef.getAndSet(null)
        } ?: return
        current.cancelled.set(true)
        current.thread?.interrupt()
        closeSessionOnce(current, current.server, current.platform)
    }

    private fun closeSessionOnce(
        session: WorkerSession,
        fallbackServer: CommandServer?,
        fallbackPlatform: AndroidPlatformInterface?,
    ) {
        if (!session.resourcesClosed.compareAndSet(false, true)) return
        val srv = session.server ?: fallbackServer
        val plt = session.platform ?: fallbackPlatform
        session.server = null
        session.platform = null
        closeSessionResources(srv, plt)
    }

    private class WorkerSession(val cancelled: AtomicBoolean) {
        val resourcesClosed = AtomicBoolean(false)

        @Volatile
        var thread: Thread? = null

        @Volatile
        var server: CommandServer? = null

        @Volatile
        var platform: AndroidPlatformInterface? = null
    }

    companion object {
        const val ACTION_START = "com.mistmanager.vipvpn.action.START"
        const val ACTION_STOP = "com.mistmanager.vipvpn.action.STOP"
        const val ACTION_RESUME_NOW = "com.mistmanager.vipvpn.action.RESUME_NOW"
        const val ACTION_RELOAD_AUTOPAUSE = "com.mistmanager.vipvpn.action.RELOAD_AUTOPAUSE"
        const val ACTION_TEST_PROFILE = "com.mistmanager.vipvpn.action.TEST_PROFILE"
        const val EXTRA_PROFILE_INDEX = "profile_index"

        private const val CHANNEL_ID = "vip_vpn_status"
        private const val NOTIFICATION_ID = 1001
        private val setupDone = AtomicBoolean(false)
        private val secureRandom = SecureRandom()

        fun startIntent(context: Context, profileIndex: Int): Intent =
            Intent(context, VipVpnService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_PROFILE_INDEX, profileIndex)
            }

        fun stopIntent(context: Context): Intent =
            Intent(context, VipVpnService::class.java).apply {
                action = ACTION_STOP
            }

        fun resumeIntent(context: Context): Intent =
            Intent(context, VipVpnService::class.java).apply {
                action = ACTION_RESUME_NOW
            }

        fun reloadAutoPauseIntent(context: Context): Intent =
            Intent(context, VipVpnService::class.java).apply {
                action = ACTION_RELOAD_AUTOPAUSE
            }

        @Synchronized
        fun ensureLibboxSetup(context: Context) {
            if (setupDone.get()) return
            val baseDir = context.filesDir.absolutePath
            val workingDir = File(context.filesDir, "singbox").apply { mkdirs() }.absolutePath
            val tempDir = context.cacheDir.absolutePath
            val options = SetupOptions().apply {
                basePath = baseDir
                workingPath = workingDir
                tempPath = tempDir
                fixAndroidStack = true
                logMaxLines = 300
                debug = false
            }
            Libbox.setup(options)
            setupDone.set(true)
        }

        private fun createNotificationChannel(context: Context) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                val channel = NotificationChannel(
                    CHANNEL_ID,
                    context.getString(R.string.vpn_channel_name),
                    NotificationManager.IMPORTANCE_LOW,
                ).apply {
                    description = context.getString(R.string.vpn_service_description)
                    setShowBadge(false)
                }
                manager.createNotificationChannel(channel)
            }
        }

        private fun allocatePorts(preferredLocalPort: Int): EnginePorts {
            val localPort = checkPortAvailable(preferredLocalPort)
            var apiPort = checkPortAvailable(0)
            while (apiPort == localPort) {
                apiPort = checkPortAvailable(0)
            }
            var healthPort = checkPortAvailable(0)
            while (healthPort == localPort || healthPort == apiPort) {
                healthPort = checkPortAvailable(0)
            }
            return EnginePorts(
                localPort = localPort,
                healthPort = healthPort,
                apiPort = apiPort,
                apiSecret = randomHex32(),
                probeToken = randomHex32(),
            )
        }

        private fun checkPortAvailable(port: Int): Int {
            return try {
                ServerSocket(port).use { it.localPort }
            } catch (_: Exception) {
                if (port != 0) {
                    throw IllegalStateException("Порт $port занят. Укажите свободный порт в настройках.")
                } else {
                    throw IllegalStateException("Не удалось выделить локальный порт.")
                }
            }
        }

        private fun randomHex32(): String {
            val bytes = ByteArray(32)
            secureRandom.nextBytes(bytes)
            val hex = "0123456789abcdef".toCharArray()
            val out = CharArray(bytes.size * 2)
            for (i in bytes.indices) {
                val v = bytes[i].toInt() and 0xFF
                out[i * 2] = hex[v ushr 4]
                out[i * 2 + 1] = hex[v and 0x0F]
            }
            return String(out)
        }

        private fun waitForApiReady(
            ports: EnginePorts,
            cancelled: AtomicBoolean,
            timeoutMs: Long = 10_000L,
        ) {
            val api = ClashApiClient()
            val deadline = System.nanoTime() + timeoutMs * 1_000_000L
            while (System.nanoTime() < deadline) {
                if (cancelled.get()) throw IllegalStateException("Запуск отменён.")
                if (api.stats(ports.apiPort, ports.apiSecret) != null) return
                Thread.sleep(45L)
            }
            throw IllegalStateException("Ядро не ответило за 10 секунд.")
        }

        private fun closeSessionResources(
            server: CommandServer?,
            platform: AndroidPlatformInterface?,
        ) {
            try {
                server?.closeService()
            } catch (e: Exception) {
                VpnEngineBus.appendLog("Предупреждение closeService: ${e.message}")
            }
            try {
                server?.close()
            } catch (e: Exception) {
                VpnEngineBus.appendLog("Предупреждение close: ${e.message}")
            }
            try {
                platform?.shutdown()
            } catch (e: Exception) {
                VpnEngineBus.appendLog("Предупреждение shutdown: ${e.message}")
            }
        }

        /**
         * Локальная проверка профиля без поднятия TUN-интерфейса.
         * Не мешает системной сети и не меняет маршруты Android.
         */
        fun testProfileStandalone(
            context: Context,
            profile: Profile,
            settings: Settings,
            isCancelled: () -> Boolean = { false },
        ): Long {
            ensureLibboxSetup(context)
            val endpoint = ProfileParser.parse(profile.key)
            endpoint.checkSecurity(settings.strict)
            val plan = ConnectionPlan.build(endpoint, null, settings)
            val ports = EnginePorts(
                localPort = checkPortAvailable(0),
                healthPort = checkPortAvailable(0),
                apiPort = checkPortAvailable(0),
                apiSecret = randomHex32(),
                probeToken = randomHex32(),
            )
            val configJson = ConfigPlanner.buildConfig(plan, settings, tun = false, ports = ports).toString()
            val platform = AndroidPlatformInterface(context.applicationContext, vpnService = null)
            val handler = VipCommandServerHandler(onStopRequested = {})
            val server = Libbox.newCommandServer(handler, platform)
            val cancelled = AtomicBoolean(false)
            return try {
                server.start()
                server.startOrReloadService(configJson, OverrideOptions())
                waitForApiReady(ports, cancelled)
                val (_, ms) = ClashApiClient().choose(
                    plan = plan,
                    settings = settings,
                    ports = ports,
                    preferred = 0,
                    skipCurrent = false,
                    isCancelled = isCancelled,
                )
                ms
            } finally {
                cancelled.set(true)
                closeSessionResources(server, platform)
            }
        }
    }
}
