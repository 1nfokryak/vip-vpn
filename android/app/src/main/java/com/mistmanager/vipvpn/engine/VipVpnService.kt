package com.mistmanager.vipvpn.engine

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import com.mistmanager.vipvpn.MainActivity
import com.mistmanager.vipvpn.R
import com.mistmanager.vipvpn.VipVpnApp
import com.mistmanager.vipvpn.core.AppState
import com.mistmanager.vipvpn.core.AutoPauseDecision
import com.mistmanager.vipvpn.core.AutoPauseMode
import com.mistmanager.vipvpn.core.AutoPauseStateMachine
import com.mistmanager.vipvpn.core.LogRedactor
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
import java.net.InetAddress
import java.net.ServerSocket
import java.security.SecureRandom
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class VipVpnService : VpnService() {
    private val workerRef = AtomicReference<WorkerSession?>(null)
    private val apiClient = ClashApiClient()
    private val lock = Any()
    private val main = Handler(Looper.getMainLooper())
    private val autoPauseLock = Any()
    private val autoPauseSm = AutoPauseStateMachine()
    private val workerWakeLock = Object()
    private val retryWakeLock = Object()
    private val startGeneration = AtomicLong(0L)
    private val lifecycleExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "vip-vpn-lifecycle").apply { isDaemon = true }
    }
    private val screenOffResumeExecutor = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "vip-vpn-screen-off-resume").apply { isDaemon = true }
    }
    private var screenOffResumeFuture: ScheduledFuture<*>? = null
    private var screenOffWakeLock: PowerManager.WakeLock? = null
    private var holdTunPfd: ParcelFileDescriptor? = null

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

    @Volatile
    private var lastNotificationText: String = ""

    @Volatile
    private var screenInteractive: Boolean = true

    @Volatile
    private var activeMonitor: HealthMonitor? = null

    @Volatile
    private var lastWorkingLinkIndex: Int = 0

    @Volatile
    private var lastWorkingProfileIdentity: String = ""

    private var screenReceiver: BroadcastReceiver? = null

    override fun onCreate() {
        super.onCreate()
        ensureLibboxSetup(this)
        createNotificationChannel(this)
        registerScreenReceiver()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn(userInitiated = true)
                return START_NOT_STICKY
            }
            ACTION_RESUME_NOW -> {
                // Вызываем startForeground безусловно до любых проверок, чтобы избежать
                // ForegroundServiceDidNotStartInTimeException на Android 8–14+.
                if (!startForegroundSafe(lastNotificationText.ifEmpty { "Подключение…" })) {
                    return START_NOT_STICKY
                }
                if (VpnEngineBus.status.value !is VpnStatus.Paused) {
                    if (workerRef.get() == null) {
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf()
                        return START_NOT_STICKY
                    }
                    return START_STICKY
                }
                cancelScreenOffResumeTimer()
                synchronized(autoPauseLock) {
                    autoPauseSm.onManualResume()
                }
                val forceTun = isAlwaysOnLaunch(intent)
                startVpnAsync(pausedProfileIndex ?: currentProfileIndex, forceTun = forceTun)
                return START_STICKY
            }
            ACTION_RELOAD_AUTOPAUSE -> {
                submitLifecycle {
                    val state = runCatching { loadAppState() }.getOrNull()
                    if (state != null) {
                        configureAutoPauseMonitor(state.settings)
                    }
                    main.post {
                        val isActiveOrPaused = workerRef.get() != null ||
                            VpnEngineBus.status.value is VpnStatus.Paused
                        if (!isActiveOrPaused) {
                            stopSelf()
                        }
                    }
                }
                return START_STICKY
            }
            ACTION_TEST_PROFILE -> {
                val index = intent.getIntExtra(EXTRA_PROFILE_INDEX, -1)
                if (index >= 0) {
                    runProfileTest(index)
                } else if (workerRef.get() == null && VpnEngineBus.status.value !is VpnStatus.Paused) {
                    stopSelf()
                }
                return START_NOT_STICKY
            }
            ACTION_START, VpnService.SERVICE_INTERFACE, null -> {
                if (!startForegroundSafe(lastNotificationText.ifEmpty { "Подключение…" })) {
                    return START_NOT_STICKY
                }
                if (workerRef.get() != null || VpnEngineBus.status.value is VpnStatus.Paused) {
                    return START_STICKY
                }
                synchronized(autoPauseLock) {
                    autoPauseSm.onManualResume()
                }
                val requestedIndex = intent?.getIntExtra(EXTRA_PROFILE_INDEX, -1) ?: -1
                val forceTun = isAlwaysOnLaunch(intent)
                startVpnAsync(requestedIndex.takeIf { it >= 0 }, forceTun = forceTun)
                return START_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    override fun onRevoke() {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            main.post { onRevoke() }
            return
        }
        VpnEngineBus.appendLog("Android отозвал разрешение VPN.")
        stopVpn(userInitiated = false)
        super.onRevoke()
    }

    override fun onDestroy() {
        startGeneration.incrementAndGet()
        main.removeCallbacksAndMessages(null)
        unregisterScreenReceiver()
        cancelScreenOffResumeTimer()
        stopAutoPauseMonitor()
        synchronized(autoPauseLock) {
            autoPauseSm.onManualStop()
        }
        val current = detachWorker()
        if (current != null) {
            current.cancelled.set(true)
            current.thread?.interrupt()
            wakeWorker()
            wakeRetry()
            runCatching {
                lifecycleExecutor.execute {
                    waitAndCloseWorker(current)
                }
            }
        }
        val curStatus = VpnEngineBus.status.value
        if (curStatus !is VpnStatus.Disconnected && curStatus !is VpnStatus.Error) {
            VpnEngineBus.setTraffic(0L, 0L)
            VpnEngineBus.setStatus(VpnStatus.Disconnected, "Отключено", null)
        }
        screenOffResumeExecutor.shutdownNow()
        lifecycleExecutor.shutdown()
        super.onDestroy()
    }

    private fun isAlwaysOnLaunch(intent: Intent?): Boolean {
        if (intent?.action == VpnService.SERVICE_INTERFACE) return true
        return Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            runCatching { isAlwaysOn }.getOrDefault(false)
    }

    private fun isLockdownActive(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            runCatching { isLockdownEnabled }.getOrDefault(true)

    private fun registerScreenReceiver() {
        val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
        screenInteractive = runCatching { pm?.isInteractive ?: true }.getOrDefault(true)
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context?, intent: Intent?) {
                when (intent?.action) {
                    Intent.ACTION_SCREEN_OFF -> screenInteractive = false
                    Intent.ACTION_SCREEN_ON -> {
                        screenInteractive = true
                        activeMonitor?.scheduleImmediateCheck()
                        wakeWorker()
                        wakeRetry()
                    }
                }
            }
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
        }
        val ok = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                registerReceiver(receiver, filter)
            }
            true
        }.getOrDefault(false)
        screenReceiver = if (ok) receiver else null
    }

    private fun unregisterScreenReceiver() {
        val receiver = screenReceiver ?: return
        screenReceiver = null
        runCatching { unregisterReceiver(receiver) }
    }

    private fun wakeWorker() {
        synchronized(workerWakeLock) {
            workerWakeLock.notifyAll()
        }
    }

    private fun wakeRetry() {
        synchronized(retryWakeLock) {
            retryWakeLock.notifyAll()
        }
    }

    private fun submitLifecycle(task: () -> Unit) {
        if (lifecycleExecutor.isShutdown) return
        runCatching { lifecycleExecutor.execute(task) }
    }

    private fun startForegroundSafe(statusText: String): Boolean {
        lastNotificationText = statusText
        val notification = buildNotification(statusText)
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
                )
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
            true
        }.onFailure { e ->
            val msg = LogRedactor.redact(e.message ?: e::class.java.simpleName)
            VpnEngineBus.appendLog("Не удалось запустить фоновый сервис VPN: $msg")
            stopSelf()
        }.getOrDefault(false)
    }

    private fun updateNotification(statusText: String) {
        if (statusText == lastNotificationText) return
        if (!screenInteractive) return
        lastNotificationText = statusText
        val manager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        manager.notify(NOTIFICATION_ID, buildNotification(statusText))
    }

    private fun updatePausedNotification(appLabel: String) {
        val pausedText = "Пауза · $appLabel"
        lastNotificationText = pausedText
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

        val resumePending = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            PendingIntent.getForegroundService(
                this,
                2,
                resumeIntent(this),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        } else {
            PendingIntent.getService(
                this,
                2,
                resumeIntent(this),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        }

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

        val stopPending = PendingIntent.getService(
            this,
            1,
            stopIntent(this),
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

    private fun startVpnAsync(requestedIndex: Int?, forceTun: Boolean) {
        val gen = startGeneration.incrementAndGet()
        // Мгновенно отменяем прежний воркер без блокировки Main Thread.
        detachWorker()?.let { prev ->
            prev.cancelled.set(true)
            prev.thread?.interrupt()
            wakeWorker()
            wakeRetry()
        }
        submitLifecycle {
            if (startGeneration.get() != gen) return@submitLifecycle
            val state = try {
                loadAppState()
            } catch (_: Exception) {
                main.post {
                    if (startGeneration.get() == gen) {
                        failStart("Не удалось прочитать сохранённые профили.")
                    }
                }
                return@submitLifecycle
            }
            if (startGeneration.get() != gen) return@submitLifecycle

            val profileIndex = requestedIndex ?: state.selected
            val profile = state.profiles.getOrNull(profileIndex)
            if (profile == null) {
                main.post {
                    if (startGeneration.get() == gen) {
                        failStart("Нет выбранного профиля для подключения.")
                    }
                }
                return@submitLifecycle
            }

            val settings = state.settings
            val useTun = forceTun || settings.mode.effectiveAndroidMode() == VpnMode.Tun
            val reserveProfile = state.reserveProfile()?.takeIf { it.key != profile.key }
            val profileIdentity = profile.identityHex()
            if (lastWorkingProfileIdentity != profileIdentity) {
                lastWorkingProfileIdentity = profileIdentity
                lastWorkingLinkIndex = 0
            }

            // Ожидаем полного закрытия предыдущего ядра и освобождения портов до старта нового.
            // join() выполняется вне coreStartLock, чтобы не заблокировать завершающийся поток.
            val prevWorker = detachWorker()
            val prevActive = activeWorkerRef.getAndSet(null)
            prevWorker?.let { waitForWorkerExit(it) }
            if (prevActive != null && prevActive !== prevWorker) {
                waitForWorkerExit(prevActive)
            }
            synchronized(coreStartLock) {
                if (startGeneration.get() != gen) return@submitLifecycle
                prevWorker?.let { closeIfStarted(it) }
                if (prevActive != null && prevActive !== prevWorker) {
                    closeIfStarted(prevActive)
                }
            }
            if (startGeneration.get() != gen) return@submitLifecycle

            currentProfileIndex = profileIndex
            pausedProfileIndex = null
            activeProfileName = profile.name

            val cancelled = AtomicBoolean(false)
            val session = WorkerSession(cancelled)
            synchronized(lock) {
                if (startGeneration.get() != gen) return@submitLifecycle
                workerRef.set(session)
            }

            main.post {
                if (workerRef.get() === session && !cancelled.get()) {
                    updateNotification("Подготовка подключения…")
                    VpnEngineBus.setStatus(VpnStatus.Connecting("Подключение…"), "Подключение…", profileIndex)
                    VpnEngineBus.appendLog(
                        "Запуск профиля «${profile.name}» (${if (useTun) "TUN" else "локальный прокси"})…",
                    )
                }
            }

            synchronized(autoPauseLock) {
                autoPauseSm.onVpnConnected()
            }
            configureAutoPauseMonitor(settings)

            val thread = Thread({
                runVpnWorker(
                    session = session,
                    profileIndex = profileIndex,
                    profile = profile,
                    profileIdentity = profileIdentity,
                    reserveProfile = reserveProfile,
                    settings = settings,
                    tun = useTun,
                )
            }, "vip-vpn-worker").apply { isDaemon = true }
            session.thread = thread
            activeWorkerCount.incrementAndGet()
            thread.start()
        }
    }

    private fun runVpnWorker(
        session: WorkerSession,
        profileIndex: Int,
        profile: Profile,
        profileIdentity: String,
        reserveProfile: Profile?,
        settings: Settings,
        tun: Boolean,
    ) {
        try {
            // Проверка конфигурации выполняется один раз; ошибки безопасности/валидации
            // не повторяем в цикле восстановления.
            settings.validate()
            val primaryEndpoint = ProfileParser.parse(profile.key)
            primaryEndpoint.checkSecurity(settings.strict)
            val reserveEndpoint = reserveProfile?.let {
                ProfileParser.parse(it.key).also { ep -> ep.checkSecurity(true) }
            }
            val plan = ConnectionPlan.build(primaryEndpoint, reserveEndpoint, settings)

            var attempt = 0
            while (!session.cancelled.get()) {
                val shouldRetry = runSingleSessionAttempt(
                    session = session,
                    profileIndex = profileIndex,
                    profileIdentity = profileIdentity,
                    plan = plan,
                    settings = settings,
                    tun = tun,
                    onHealthy = { attempt = 0 },
                )
                if (!shouldRetry || session.cancelled.get()) break
                val keepRetrying = settings.retry ||
                    (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && runCatching { isAlwaysOn }.getOrDefault(false))
                if (!keepRetrying) {
                    val msg = "Не удалось восстановить соединение. Автопереподключение отключено."
                    postForSession(session) {
                        VpnEngineBus.appendLog("Ошибка: $msg")
                        VpnEngineBus.setStatus(VpnStatus.Error(msg), msg, null)
                    }
                    break
                }
                val delayMs = RECOVERY_BACKOFFS_MS[attempt.coerceAtMost(RECOVERY_BACKOFFS_MS.lastIndex)]
                attempt++
                postForSession(session) {
                    val msg = "Повторное подключение через ${delayMs / 1000} с…"
                    VpnEngineBus.appendLog(msg)
                    VpnEngineBus.setStatus(VpnStatus.Connecting(msg), msg, profileIndex)
                    updateNotification(msg)
                }
                if (!sleepRetryBackoff(delayMs, session.cancelled)) break
            }
        } catch (e: Exception) {
            if (!session.cancelled.get()) {
                val msg = LogRedactor.redact(e.message?.takeIf { it.isNotBlank() } ?: "Ошибка запуска VPN.")
                postForSession(session) {
                    VpnEngineBus.appendLog("Ошибка: $msg")
                    VpnEngineBus.setStatus(VpnStatus.Error(msg), msg, null)
                }
            }
        } finally {
            activeMonitor = null
            activeWorkerCount.decrementAndGet()
            activeWorkerRef.compareAndSet(session, null)
            closeSessionOnce(session, session.server, session.platform)
            closeHoldTun()
            postForSession(session) {
                workerRef.compareAndSet(session, null)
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

    private fun isAlwaysOnNow(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            runCatching { isAlwaysOn }.getOrDefault(false)

    private fun establishHoldTun() {
        synchronized(coreStartLock) {
            if (holdTunPfd != null) return
            val pfd = runCatching {
                Builder()
                    .setSession("VIP VPN (ожидание)")
                    .addAddress("172.30.250.1", 30)
                    .addAddress("fdfe:dcba:9876::1", 126)
                    .addRoute("0.0.0.0", 0)
                    .addRoute("::", 0)
                    .addDisallowedApplication(packageName)
                    .establish()
            }.getOrNull()
            if (pfd != null) {
                holdTunPfd = pfd
            }
        }
    }

    private fun closeHoldTun() {
        val prev = synchronized(coreStartLock) {
            val cur = holdTunPfd
            holdTunPfd = null
            cur
        } ?: return
        runCatching { prev.close() }
    }

    /**
     * Выполняет одну попытку запуска sing-box + мониторинга.
     * Возвращает true, если сбой похож на временный и стоит повторить с backoff.
     */
    private fun runSingleSessionAttempt(
        session: WorkerSession,
        profileIndex: Int,
        profileIdentity: String,
        plan: ConnectionPlan,
        settings: Settings,
        tun: Boolean,
        onHealthy: () -> Unit,
    ): Boolean {
        var platform: AndroidPlatformInterface? = null
        var server: CommandServer? = null
        var trafficThread: Thread? = null
        val trafficStop = AtomicBoolean(false)
        var willRetry = false
        // Сбрасываем флаг закрытия перед новой попыткой восстановления.
        session.started.set(false)
        session.resourcesClosed.set(false)
        session.server = null
        session.platform = null
        try {
            val preferredIdx = if (lastWorkingProfileIdentity == profileIdentity) {
                lastWorkingLinkIndex.coerceIn(plan.links.indices)
            } else {
                0
            }
            val ports: EnginePorts
            val configJson: String
            synchronized(coreStartLock) {
                if (session.cancelled.get()) return false
                ports = allocatePorts(settings.port, tun)
                configJson = ConfigPlanner.buildConfig(
                    plan = plan,
                    settings = settings,
                    tun = tun,
                    ports = ports,
                    initialLinkIndex = preferredIdx,
                ).toString()

                VpnEngineBus.appendLog("Запуск ядра sing-box…")
                val p = AndroidPlatformInterface(
                    context = applicationContext,
                    vpnService = if (tun) this else null,
                    onPhysicalNetworkChanged = {
                        activeMonitor?.scheduleImmediateCheck()
                        wakeWorker()
                        wakeRetry()
                    },
                )
                platform = p
                val handler = VipCommandServerHandler(
                    onStopRequested = { postForSession(session) { stopVpn(userInitiated = false) } },
                )
                val cs = Libbox.newCommandServer(handler, p)
                server = cs
                session.server = cs
                session.platform = p
                activeWorkerRef.set(session)
                cs.start()
                cs.startOrReloadService(configJson, OverrideOptions())
                session.started.set(true)
                if (session.cancelled.get()) {
                    closeSessionOnce(session, cs, p)
                    return false
                }
            }

            if (session.cancelled.get()) return false
            waitForApiReady(ports, session.cancelled)
            if (session.cancelled.get()) return false
            // Новое ядро подняло свой tun0 и готово отвечать — отпускаем интерфейс ожидания.
            closeHoldTun()

            postForSession(session) {
                VpnEngineBus.setStatus(
                    VpnStatus.Connecting("Проверка HTTPS через VPN…"),
                    "Проверка HTTPS через VPN…",
                    profileIndex,
                )
                updateNotification("Проверка HTTPS через VPN…")
            }

            val (initialIdx, initialMs) = apiClient.choose(
                plan = plan,
                settings = settings,
                ports = ports,
                preferred = preferredIdx,
                skipCurrent = false,
                isCancelled = { session.cancelled.get() },
            )
            if (session.cancelled.get()) return false

            var currentIdx = initialIdx
            lastWorkingLinkIndex = currentIdx
            onHealthy()
            val initialLink = plan.links[currentIdx]
            postForSession(session) {
                publishConnected(
                    profileIndex = profileIndex,
                    ms = initialMs,
                    link = initialLink,
                    localPort = ports.localPort,
                    appProxyPort = ports.appProxyPort,
                    appProxyToken = ports.probeToken,
                    profileIdentity = profileIdentity,
                )
            }

            val pulse = TrafficPulse()
            trafficThread = startTrafficWatcher(session, ports, trafficStop, pulse)

            val monitor = HealthMonitor(
                api = apiClient,
                plan = plan,
                settings = settings,
                ports = ports,
                tun = tun,
                isCancelled = { session.cancelled.get() },
                isScreenInteractive = { screenInteractive },
            ) { event ->
                when (event) {
                    is HealthEvent.Latency -> {
                        val curLink = plan.links[currentIdx]
                        postForSession(session) {
                            publishConnected(
                                profileIndex = profileIndex,
                                ms = event.ms,
                                link = curLink,
                                localPort = ports.localPort,
                                appProxyPort = ports.appProxyPort,
                                appProxyToken = ports.probeToken,
                                profileIdentity = profileIdentity,
                                log = false,
                            )
                        }
                    }
                    is HealthEvent.Alert -> {
                        VpnEngineBus.appendLog(event.message)
                    }
                    is HealthEvent.Degraded -> {
                        postForSession(session) {
                            VpnEngineBus.setStatus(
                                VpnStatus.Degraded(
                                    message = event.message,
                                    appProxyPort = ports.appProxyPort,
                                    appProxyToken = ports.probeToken,
                                ),
                                event.message,
                                profileIndex,
                            )
                            updateNotification(event.message)
                        }
                    }
                    is HealthEvent.Switched -> {
                        lastWorkingLinkIndex = event.index
                        postForSession(session) {
                            publishConnected(
                                profileIndex = profileIndex,
                                ms = event.ms,
                                link = event.link,
                                localPort = ports.localPort,
                                appProxyPort = ports.appProxyPort,
                                appProxyToken = ports.probeToken,
                                profileIdentity = profileIdentity,
                                log = true,
                            )
                        }
                    }
                }
            }
            monitor.setPulse(pulse)
            activeMonitor = monitor
            monitor.checkInitialDns(currentIdx)

            while (!session.cancelled.get()) {
                val switched = monitor.poll(currentIdx)
                if (switched != null) {
                    val changed = switched.first != currentIdx
                    currentIdx = switched.first
                    lastWorkingLinkIndex = currentIdx
                    if (changed || !monitor.isDnsActive) {
                        monitor.checkInitialDns(currentIdx)
                    }
                }
                if (monitor.unresponsive()) {
                    VpnEngineBus.appendLog("Ядро sing-box перестало отвечать. Перезапуск сеанса…")
                    willRetry = true
                    return true
                }
                val sleepMs = monitor.nextDelayMs().coerceIn(250L, 60_000L)
                if (!sleepInterruptible(sleepMs, session.cancelled)) break
            }
            return false
        } catch (e: IllegalArgumentException) {
            throw e
        } catch (e: Exception) {
            if (session.cancelled.get()) return false
            val msg = LogRedactor.redact(e.message?.takeIf { it.isNotBlank() } ?: "Временный сбой VPN.")
            VpnEngineBus.appendLog("Сбой сеанса: $msg")
            willRetry = true
            return true
        } finally {
            activeMonitor = null
            trafficStop.set(true)
            VpnEngineBus.notifyTrafficWaiters()
            trafficThread?.interrupt()
            activeWorkerRef.compareAndSet(session, null)
            // При переходе в backoff атомарно подменяем мёртвый tun0 на интерфейс ожидания,
            // чтобы не было ни миллисекунды утечки трафика мимо VPN.
            if (tun && !session.cancelled.get() && willRetry && (settings.retry || isAlwaysOnNow())) {
                establishHoldTun()
            }
            closeSessionOnce(session, server, platform)
        }
    }

    private fun startTrafficWatcher(
        session: WorkerSession,
        ports: EnginePorts,
        trafficStop: AtomicBoolean,
        pulse: TrafficPulse,
    ): Thread = Thread({
        val isStopped = { session.cancelled.get() || trafficStop.get() }
        while (!isStopped()) {
            if (!VpnEngineBus.waitForTrafficSubscribers(trafficStop)) break
            if (isStopped()) break
            apiClient.streamTraffic(
                apiPort = ports.apiPort,
                secret = ports.apiSecret,
                isCancelled = { isStopped() || !VpnEngineBus.hasTrafficSubscribers },
                onSample = { down, up ->
                    pulse.record(down, up)
                    if (pulse.isStalled()) {
                        wakeWorker()
                    }
                    postForSession(session) { VpnEngineBus.setTraffic(down, up) }
                },
            )
            if (!isStopped()) {
                try {
                    Thread.sleep(TRAFFIC_RETRY_MS)
                } catch (_: InterruptedException) {
                    break
                }
            }
        }
    }, "vip-traffic-watcher").apply {
        isDaemon = true
        start()
    }

    private fun sleepRetryBackoff(ms: Long, cancelled: AtomicBoolean): Boolean {
        if (cancelled.get()) return false
        if (ms <= 0L) return true
        val cm = runCatching {
            getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        }.getOrNull()
        var callback: ConnectivityManager.NetworkCallback? = null
        val wokeByNetwork = AtomicBoolean(false)
        if (cm != null) {
            @Suppress("DEPRECATION")
            val initialNetworks = runCatching { cm.allNetworks.toSet() }.getOrDefault(emptySet())
            val initialValidated = initialNetworks.filterTo(HashSet()) { net ->
                runCatching {
                    cm.getNetworkCapabilities(net)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
                }.getOrDefault(false)
            }
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    if (network !in initialNetworks && wokeByNetwork.compareAndSet(false, true)) {
                        wakeRetry()
                    }
                }

                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                    if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) &&
                        network !in initialValidated &&
                        wokeByNetwork.compareAndSet(false, true)
                    ) {
                        wakeRetry()
                    }
                }
            }
            val req = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            if (runCatching { cm.registerNetworkCallback(req, cb) }.isSuccess) {
                callback = cb
            }
        }
        try {
            synchronized(retryWakeLock) {
                if (cancelled.get() || wokeByNetwork.get()) return !cancelled.get()
                try {
                    retryWakeLock.wait(ms)
                } catch (_: InterruptedException) {
                    return false
                }
            }
            return !cancelled.get()
        } finally {
            if (cm != null && callback != null) {
                runCatching { cm.unregisterNetworkCallback(callback) }
            }
        }
    }

    private fun sleepInterruptible(ms: Long, cancelled: AtomicBoolean): Boolean {
        if (cancelled.get()) return false
        if (ms <= 0L) return true
        synchronized(workerWakeLock) {
            if (cancelled.get()) return false
            try {
                workerWakeLock.wait(ms)
            } catch (_: InterruptedException) {
                return false
            }
        }
        return !cancelled.get()
    }

    private fun postForSession(session: WorkerSession, action: () -> Unit) {
        main.post {
            if (workerRef.get() === session && !session.cancelled.get()) action()
        }
    }

    private fun publishConnected(
        profileIndex: Int,
        ms: Long,
        link: PlanLink,
        localPort: Int,
        appProxyPort: Int,
        appProxyToken: String,
        profileIdentity: String,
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
                localPort = localPort,
                profileIndex = profileIndex,
                appProxyPort = appProxyPort,
                appProxyToken = appProxyToken,
                profileIdentity = profileIdentity,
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
        Thread({
            try {
                val state = runCatching { loadAppState() }.getOrNull() ?: return@Thread
                val profile = state.profiles.getOrNull(index) ?: return@Thread
                try {
                    val ms = testProfileStandalone(applicationContext, profile, state.settings)
                    VpnEngineBus.setProfilePing(index, ms)
                    VpnEngineBus.appendLog("Проверка «${profile.name}»: $ms мс (HTTPS OK).")
                } catch (e: Exception) {
                    val msg = LogRedactor.redact(e.message ?: "нет ответа HTTPS.")
                    VpnEngineBus.appendLog("Проверка «${profile.name}»: $msg")
                }
            } finally {
                main.post {
                    if (workerRef.get() == null && VpnEngineBus.status.value !is VpnStatus.Paused) {
                        stopSelf()
                    }
                }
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
        startGeneration.incrementAndGet()
        cancelScreenOffResumeTimer()
        stopAutoPauseMonitor()
        synchronized(autoPauseLock) {
            autoPauseSm.onManualStop()
        }
        pausedProfileIndex = null
        lastWorkingLinkIndex = 0
        lastWorkingProfileIdentity = ""
        val current = detachWorker()
        if (current != null) {
            current.cancelled.set(true)
            current.thread?.interrupt()
            wakeWorker()
            wakeRetry()
            submitLifecycle {
                waitForWorkerExit(current)
                synchronized(coreStartLock) {
                    closeIfStarted(current)
                }
                closeHoldTun()
            }
        } else {
            submitLifecycle { closeHoldTun() }
        }
        if (userInitiated) {
            VpnEngineBus.appendLog("Отключено пользователем.")
        }
        VpnEngineBus.setTraffic(0L, 0L)
        VpnEngineBus.setStatus(VpnStatus.Disconnected, "Отключено", null)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun configureAutoPauseMonitor(settings: Settings) {
        val lockdown = isLockdownActive()
        val normalizedPackages = if (settings.autoPause && !lockdown && UsageAccess.hasPermission(this)) {
            settings.autoPausePackages
                .map { it.trim().lowercase(Locale.ROOT) }
                .filter { it.isNotEmpty() }
                .toSet()
        } else {
            emptySet()
        }
        cachedAutoPausePackages = normalizedPackages
        if (normalizedPackages.isNotEmpty()) {
            startAutoPauseMonitorIfNeeded()
        } else {
            stopAutoPauseMonitor()
        }
        val decision = synchronized(autoPauseLock) {
            autoPauseSm.onPackagesChanged(normalizedPackages)
        }
        if (decision is AutoPauseDecision.Resume) {
            main.post { handleAutoPauseDecision(decision) }
        }
    }

    private fun startAutoPauseMonitorIfNeeded() {
        synchronized(autoPauseLock) {
            if (usageMonitor != null) return
            lateinit var monitor: UsageStatsMonitor
            // События от старого наблюдателя не должны запускать VPN после
            // ручного отключения или менять уже новый сеанс.
            fun dispatch(action: () -> Unit) {
                main.post { if (usageMonitor === monitor) action() }
            }
            monitor = UsageStatsMonitor(
                context = applicationContext,
                onForegroundPackage = { pkg, nowMs ->
                    dispatch {
                        val decision = synchronized(autoPauseLock) {
                            autoPauseSm.onForegroundPackage(pkg, cachedAutoPausePackages, nowMs)
                        }
                        handleAutoPauseDecision(decision)
                    }
                },
                onTick = { nowMs ->
                    dispatch {
                        val decision = synchronized(autoPauseLock) {
                            autoPauseSm.onTick(nowMs)
                        }
                        handleAutoPauseDecision(decision)
                    }
                },
                isOverlay = { pkg ->
                    synchronized(autoPauseLock) { autoPauseSm.isTransientOverlay(pkg) }
                },
                isAutoPaused = {
                    synchronized(autoPauseLock) { autoPauseSm.mode == AutoPauseMode.AutoPaused }
                },
                onAccessLost = {
                    dispatch {
                        VpnEngineBus.appendLog("Автопауза недоступна. Проверьте доступ к данным об использовании.")
                        cachedAutoPausePackages = emptySet()
                        stopAutoPauseMonitor()
                        val decision = synchronized(autoPauseLock) {
                            autoPauseSm.onPackagesChanged(emptySet())
                        }
                        handleAutoPauseDecision(decision)
                    }
                },
                onScreenOff = {
                    synchronized(autoPauseLock) {
                        if (usageMonitor === monitor &&
                            autoPauseSm.mode == AutoPauseMode.AutoPaused &&
                            !screenOffResumeExecutor.isShutdown
                        ) {
                            autoPauseSm.onScreenOff(SystemClock.elapsedRealtime())
                            screenOffResumeFuture?.cancel(false)
                            acquireScreenOffWakeLock()
                            val scheduled = runCatching {
                                screenOffResumeExecutor.schedule(
                                    {
                                        try {
                                            val decision = synchronized(autoPauseLock) {
                                                screenOffResumeFuture = null
                                                if (usageMonitor !== monitor) {
                                                    AutoPauseDecision.None
                                                } else {
                                                    autoPauseSm.onTick(SystemClock.elapsedRealtime())
                                                }
                                            }
                                            if (decision is AutoPauseDecision.Resume) {
                                                main.post {
                                                    val stillCurrent = synchronized(autoPauseLock) {
                                                        usageMonitor === monitor
                                                    }
                                                    if (stillCurrent) {
                                                        handleAutoPauseDecision(decision)
                                                    }
                                                }
                                            }
                                        } finally {
                                            releaseScreenOffWakeLock()
                                        }
                                    },
                                    autoPauseSm.screenOffResumeDelayMs,
                                    TimeUnit.MILLISECONDS,
                                )
                            }.getOrNull()
                            screenOffResumeFuture = scheduled
                            if (scheduled == null) {
                                releaseScreenOffWakeLock()
                            }
                        }
                    }
                },
                onScreenUnlocked = {
                    synchronized(autoPauseLock) {
                        cancelScreenOffResumeTimer()
                        if (usageMonitor === monitor) {
                            autoPauseSm.onScreenUnlocked()
                        }
                    }
                },
            )
            usageMonitor = monitor
            monitor.start()
        }
    }

    private fun acquireScreenOffWakeLock() {
        val wl = screenOffWakeLock ?: run {
            val pm = getSystemService(Context.POWER_SERVICE) as? PowerManager
            pm?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "vip-vpn:autopause-resume")?.apply {
                setReferenceCounted(false)
            }.also { screenOffWakeLock = it }
        }
        runCatching { wl?.acquire(SCREEN_OFF_WAKE_LOCK_MS) }
    }

    private fun releaseScreenOffWakeLock() {
        val wl = synchronized(autoPauseLock) { screenOffWakeLock }
        runCatching {
            if (wl?.isHeld == true) wl.release()
        }
    }

    private fun cancelScreenOffResumeTimer() {
        val future = synchronized(autoPauseLock) {
            val current = screenOffResumeFuture
            screenOffResumeFuture = null
            current
        }
        future?.cancel(false)
        releaseScreenOffWakeLock()
    }

    private fun stopAutoPauseMonitor() {
        cancelScreenOffResumeTimer()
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
                // Повторная проверка Lockdown прямо перед остановкой tun0.
                if (isLockdownActive()) {
                    VpnEngineBus.appendLog("Автопауза пропущена: включена блокировка трафика без VPN (Lockdown).")
                    synchronized(autoPauseLock) {
                        autoPauseSm.onManualResume()
                    }
                    return
                }
                val pkg = decision.triggerPackage
                val label = resolveAppLabel(pkg)
                VpnEngineBus.appendLog("Автопауза: открыто «$label», VPN отключён.")
                pausedProfileIndex = currentProfileIndex
                startGeneration.incrementAndGet()
                val current = detachWorker()
                if (current != null) {
                    current.cancelled.set(true)
                    current.thread?.interrupt()
                    wakeWorker()
                    wakeRetry()
                    submitLifecycle {
                        waitForWorkerExit(current)
                        synchronized(coreStartLock) {
                            closeIfStarted(current)
                        }
                    }
                }
                VpnEngineBus.setTraffic(0L, 0L)
                VpnEngineBus.setStatus(
                    VpnStatus.Paused(pkg, label),
                    "Пауза · $label",
                    pausedProfileIndex,
                )
                updatePausedNotification(label)
            }
            AutoPauseDecision.Resume -> {
                cancelScreenOffResumeTimer()
                val shouldResume = synchronized(autoPauseLock) {
                    autoPauseSm.mode == AutoPauseMode.ActiveVpn
                }
                if (!shouldResume) return
                VpnEngineBus.appendLog("Автопауза завершена. Включаем VPN обратно…")
                if (!startForegroundSafe("Подключение…")) return
                val forceTun = isAlwaysOnLaunch(null)
                startVpnAsync(pausedProfileIndex ?: currentProfileIndex, forceTun = forceTun)
            }
        }
    }

    private fun resolveAppLabel(packageName: String): String = runCatching {
        val appInfo = packageManager.getApplicationInfo(packageName, 0)
        packageManager.getApplicationLabel(appInfo).toString().ifBlank { packageName }
    }.getOrDefault(packageName)

    private fun detachWorker(): WorkerSession? = synchronized(lock) {
        workerRef.getAndSet(null)
    }

    private fun waitForWorkerExit(session: WorkerSession) {
        session.cancelled.set(true)
        session.thread?.interrupt()
        wakeWorker()
        wakeRetry()
        val t = session.thread
        if (t != null && t !== Thread.currentThread()) {
            try {
                t.join(WORKER_JOIN_TIMEOUT_MS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
    }

    private fun closeIfStarted(session: WorkerSession) {
        if (session.started.get()) {
            closeSessionOnce(session, session.server, session.platform)
        }
    }

    private fun waitAndCloseWorker(session: WorkerSession) {
        waitForWorkerExit(session)
        closeIfStarted(session)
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
        val started = AtomicBoolean(false)
        val resourcesClosed = AtomicBoolean(false)

        @Volatile
        var thread: Thread? = null

        @Volatile
        var server: CommandServer? = null

        @Volatile
        var platform: AndroidPlatformInterface? = null
    }

    companion object {
        private val coreStartLock = Any()
        private val activeWorkerCount = AtomicInteger(0)
        private val activeWorkerRef = AtomicReference<WorkerSession?>(null)
        private val RECOVERY_BACKOFFS_MS = longArrayOf(2_000L, 5_000L, 10_000L, 20_000L, 30_000L)
        private const val WORKER_JOIN_TIMEOUT_MS = 2_000L
        private const val TRAFFIC_RETRY_MS = 3_000L
        private const val SCREEN_OFF_WAKE_LOCK_MS = 20_000L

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

        private fun allocatePorts(preferredLocalPort: Int, tun: Boolean): EnginePorts {
            val localPort = if (tun) 0 else checkPortAvailable(preferredLocalPort)
            var apiPort = checkPortAvailable(0)
            while (localPort != 0 && apiPort == localPort) {
                apiPort = checkPortAvailable(0)
            }
            var healthPort = checkPortAvailable(0)
            while (healthPort == apiPort || (localPort != 0 && healthPort == localPort)) {
                healthPort = checkPortAvailable(0)
            }
            var appProxyPort = checkPortAvailable(0)
            while (appProxyPort == apiPort || appProxyPort == healthPort || (localPort != 0 && appProxyPort == localPort)) {
                appProxyPort = checkPortAvailable(0)
            }
            return EnginePorts(
                localPort = localPort,
                healthPort = healthPort,
                apiPort = apiPort,
                apiSecret = randomHex32(),
                probeToken = randomHex32(),
                appProxyPort = appProxyPort,
            )
        }

        private fun checkPortAvailable(port: Int): Int {
            return try {
                ServerSocket(port, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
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
            extraCancelled: () -> Boolean = { false },
        ) {
            val api = ClashApiClient()
            val deadline = System.nanoTime() + timeoutMs * 1_000_000L
            while (System.nanoTime() < deadline) {
                if (cancelled.get() || extraCancelled()) {
                    throw IllegalStateException("Запуск отменён.")
                }
                if (api.ready(ports.apiPort, ports.apiSecret, connectTimeoutMs = 40)) return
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
            val cancelled = AtomicBoolean(false)
            synchronized(coreStartLock) {
                if (activeWorkerCount.get() > 0 || activeWorkerRef.get() != null) {
                    throw IllegalStateException("Отключите активный VPN перед проверкой отдельного профиля.")
                }
                val ports = EnginePorts(
                    localPort = checkPortAvailable(0),
                    healthPort = checkPortAvailable(0),
                    apiPort = checkPortAvailable(0),
                    apiSecret = randomHex32(),
                    probeToken = randomHex32(),
                )
                val configJson = ConfigPlanner.buildConfig(
                    plan = plan,
                    settings = settings,
                    tun = false,
                    ports = ports,
                    cacheFilePath = null,
                ).toString()
                val platform = AndroidPlatformInterface(context.applicationContext, vpnService = null)
                val handler = VipCommandServerHandler(onStopRequested = {})
                val server = Libbox.newCommandServer(handler, platform)
                return try {
                    server.start()
                    server.startOrReloadService(configJson, OverrideOptions())
                    waitForApiReady(ports, cancelled, extraCancelled = isCancelled)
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
}
