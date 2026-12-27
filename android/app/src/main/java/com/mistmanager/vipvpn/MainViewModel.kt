package com.mistmanager.vipvpn

import android.app.Application
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.net.VpnService
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.mistmanager.vipvpn.core.AppState
import com.mistmanager.vipvpn.core.BundleCodec
import com.mistmanager.vipvpn.core.IncomingImport
import com.mistmanager.vipvpn.core.LogRedactor
import com.mistmanager.vipvpn.core.Profile
import com.mistmanager.vipvpn.core.ProfileParser
import com.mistmanager.vipvpn.core.RussianAppsPreset
import com.mistmanager.vipvpn.core.Settings
import com.mistmanager.vipvpn.core.SubscriptionClient
import com.mistmanager.vipvpn.core.UpdateManager
import com.mistmanager.vipvpn.engine.UsageAccess
import com.mistmanager.vipvpn.engine.VipVpnService
import com.mistmanager.vipvpn.engine.VpnEngineBus
import com.mistmanager.vipvpn.ui.ActiveDialog
import com.mistmanager.vipvpn.ui.InstalledAppInfo
import com.mistmanager.vipvpn.ui.ProfileRowInfo
import com.mistmanager.vipvpn.ui.UiActions
import com.mistmanager.vipvpn.ui.UiState
import com.mistmanager.vipvpn.ui.UpdateUiState
import com.mistmanager.vipvpn.ui.VpnStatus
import com.mistmanager.vipvpn.ui.requestProxyAuth
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.io.RandomAccessFile
import java.security.SecureRandom
import java.util.Arrays
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HttpsURLConnection

sealed interface UiEffect {
    data class RequestStartVpn(val profileIndex: Int) : UiEffect
    data object StopVpn : UiEffect
    data object OpenFileImport : UiEffect
    data object OpenQrImageImport : UiEffect
    data class ExportJson(val suggestedName: String, val content: String) : UiEffect
    data object OpenAlwaysOnVpnSettings : UiEffect
    data object OpenUsageAccessSettings : UiEffect
    data object ResumeFromPause : UiEffect
    data class CopyText(val label: String, val text: String) : UiEffect
    data class OpenUrl(val url: String) : UiEffect
    data class InstallApk(val apkPath: String) : UiEffect
}

private data class TransientUiState(
    val activeDialog: ActiveDialog = ActiveDialog.None,
    val installedApps: List<InstalledAppInfo> = emptyList(),
    val hasUsageAccess: Boolean = false,
    val loadingSubscription: Boolean = false,
    val testingIndex: Int? = null,
    val bannerNotice: String? = null,
    val errorDialog: String? = null,
    val pendingImportProfilesCount: Int = 0,
    val updateState: UpdateUiState = UpdateUiState.Idle,
    val storageLoadFailed: Boolean = false,
)

private data class StatusSnapshot(
    val status: VpnStatus,
    val statusText: String,
    val activeProfileIndex: Int?,
    val logs: List<String>,
)

class MainViewModel(application: Application) : AndroidViewModel(application), UiActions {
    private val app = application as VipVpnApp
    private val store = app.store

    private val _appState = MutableStateFlow(AppState())
    private val _transient = MutableStateFlow(TransientUiState())
    private val _effects = Channel<UiEffect>(Channel.BUFFERED)
    val effects = _effects.receiveAsFlow()

    @Volatile
    private var savedStateLoaded = CompletableDeferred<Boolean>()
    private val saveLock = Mutex()
    private var lastSave: Job? = null
    @Volatile
    private var saveSucceeded = true
    private var autoConnectAttempted = false

    private var provisioningJob: Job? = null
    private val provisioningRequeue = AtomicBoolean(false)
    private var pendingImport: IncomingImport? = null
    private var importId = 0L

    private var updateDownloadJob: Job? = null
    private val updateDownloadCancelled = AtomicBoolean(false)

    private val activeSubConn = AtomicReference<HttpsURLConnection?>()
    private val activeSubAuth = AtomicReference<Pair<Int, String>?>(null)
    private val activeUpdateCheckConn = AtomicReference<HttpsURLConnection?>()
    private val activeUpdateCheckAuth = AtomicReference<Pair<Int, String>?>(null)
    private val activeUpdateDownloadConn = AtomicReference<HttpsURLConnection?>()
    private val activeUpdateDownloadAuth = AtomicReference<Pair<Int, String>?>(null)

    var pendingExportJson: String? = null

    // Новая строка журнала, прогресс загрузки и пинг не требуют повторного
    // разбора каждого ключа из подписки.
    private val appRows = _appState.map { appState ->
        val reserveIdx = appState.reserveIndex()
        val meta = buildMap<Int, ProfileRowInfo>(appState.profiles.size) {
            appState.profiles.forEachIndexed { idx, profile ->
                val parsed = runCatching { ProfileParser.parse(profile.key) }.getOrNull()
                put(
                    idx,
                    ProfileRowInfo(
                        protocol = parsed?.protocol ?: "Ошибка",
                        warning = parsed?.warning,
                        isReserve = reserveIdx == idx,
                    ),
                )
            }
        }
        appState to meta
    }.combine(VpnEngineBus.profilePings) { (state, meta), pings ->
        state to meta.mapValues { (idx, info) -> info.copy(pingMs = pings[idx]) }
    }

    private val statusFlow = combine(
        VpnEngineBus.status,
        VpnEngineBus.statusText,
        VpnEngineBus.activeProfileIndex,
        VpnEngineBus.logs,
    ) { status, statusText, activeIdx, logs ->
        StatusSnapshot(status, statusText, activeIdx, logs)
    }

    val uiState: StateFlow<UiState> = combine(
        appRows,
        _transient,
        statusFlow,
    ) { (appState, meta), transient, snap ->
        UiState(
            profiles = appState.profiles,
            profileMeta = meta,
            selectedIndex = appState.selected.coerceIn(0, (appState.profiles.size - 1).coerceAtLeast(0)),
            activeProfileIndex = snap.activeProfileIndex,
            status = snap.status,
            statusText = snap.statusText,
            settings = appState.settings,
            logs = snap.logs,
            activeDialog = transient.activeDialog,
            installedApps = transient.installedApps,
            hasUsageAccess = transient.hasUsageAccess,
            loadingSubscription = transient.loadingSubscription,
            testingIndex = transient.testingIndex,
            bannerNotice = transient.bannerNotice,
            errorDialog = transient.errorDialog,
            pendingImportProfilesCount = transient.pendingImportProfilesCount,
            updateState = transient.updateState,
            storageLoadFailed = transient.storageLoadFailed,
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = UiState(),
    )

    init {
        loadSavedState()
        refreshUsageAccess()
        observeRouteChanges()
        viewModelScope.launch(Dispatchers.IO) {
            UpdateManager.cleanupOldUpdates(app.cacheDir)
        }
        viewModelScope.launch {
            delay(3_000L)
            VpnEngineBus.status.first { it is VpnStatus.Connected }
            onCheckUpdate(silent = true)
        }
    }

    private fun observeRouteChanges() {
        viewModelScope.launch {
            VpnEngineBus.status.collect { status ->
                val currentAuth = runCatching { status.requestProxyAuth() }
                val toDisconnect = mutableListOf<HttpsURLConnection>()
                fun checkConn(
                    connRef: AtomicReference<HttpsURLConnection?>,
                    authRef: AtomicReference<Pair<Int, String>?>,
                ) {
                    val conn = connRef.get() ?: return
                    val expected = authRef.get()
                    if (currentAuth.isFailure || currentAuth.getOrNull() != expected) {
                        if (connRef.compareAndSet(conn, null)) {
                            toDisconnect.add(conn)
                        }
                    }
                }
                checkConn(activeSubConn, activeSubAuth)
                checkConn(activeUpdateCheckConn, activeUpdateCheckAuth)
                checkConn(activeUpdateDownloadConn, activeUpdateDownloadAuth)
                if (toDisconnect.isNotEmpty()) {
                    launch(Dispatchers.IO) {
                        toDisconnect.forEach { conn -> runCatching { conn.disconnect() } }
                    }
                }
            }
        }
    }

    private fun isActiveVpnStatus(status: VpnStatus): Boolean =
        status is VpnStatus.Connecting ||
            status is VpnStatus.Connected ||
            status is VpnStatus.Degraded ||
            status is VpnStatus.Paused

    private fun isEngineBusy(): Boolean =
        isActiveVpnStatus(VpnEngineBus.status.value) || _transient.value.testingIndex != null

    private fun loadSavedState() {
        val loadDeferred = CompletableDeferred<Boolean>()
        savedStateLoaded = loadDeferred
        viewModelScope.launch {
            val loaded = withContext(Dispatchers.IO) {
                try {
                    store.loadState()
                } catch (e: Exception) {
                    VpnEngineBus.appendLog("Ошибка загрузки профилей: ${e.message ?: "файл повреждён"}")
                    null
                }
            }
            if (loaded != null) {
                val normalized = loaded.normalizedSelection()
                _appState.value = normalized
                saveSucceeded = true
                _transient.update { it.copy(storageLoadFailed = false) }
                loadDeferred.complete(true)
                maybeAutoConnect(normalized)
            } else {
                saveSucceeded = false
                _transient.update {
                    it.copy(
                        storageLoadFailed = true,
                        errorDialog = LogRedactor.redact(
                            "Не удалось прочитать сохранённые профили. Повторите загрузку или сбросьте хранилище.",
                        ),
                    )
                }
                loadDeferred.complete(false)
            }
        }
    }

    private fun maybeAutoConnect(state: AppState) {
        if (autoConnectAttempted) return
        autoConnectAttempted = true
        if (!state.settings.auto) return
        val profile = state.current() ?: return
        if (VpnEngineBus.status.value !is VpnStatus.Disconnected) return
        if (VpnService.prepare(app) != null) return
        val allowed = runCatching {
            ProfileParser.parse(profile.key).checkSecurity(state.settings.strict)
        }
        if (allowed.isSuccess) {
            _effects.trySend(UiEffect.RequestStartVpn(state.selected))
        } else {
            showError(allowed.exceptionOrNull()?.message ?: "Профиль не прошёл проверку защиты.")
        }
    }

    override fun onRetryLoadStorage() {
        _transient.update { it.copy(errorDialog = null) }
        loadSavedState()
    }

    override fun onResetStorage() {
        viewModelScope.launch {
            saveLock.withLock {
                val deleted = withContext(Dispatchers.IO) { runCatching { store.delete() }.getOrDefault(false) }
                if (!deleted) {
                    showError("Не удалось удалить повреждённый файл хранилища.")
                    return@withLock
                }
                _appState.value = AppState()
                saveSucceeded = true
                val done = CompletableDeferred<Boolean>().apply { complete(true) }
                savedStateLoaded = done
                _transient.update {
                    it.copy(
                        storageLoadFailed = false,
                        errorDialog = null,
                        bannerNotice = "Хранилище сброшено.",
                    )
                }
                VpnEngineBus.appendLog("Хранилище профилей сброшено пользователем.")
            }
        }
    }

    private fun persistState(
        previous: AppState,
        next: AppState,
        onSaved: (() -> Unit)? = null,
    ) {
        val deferredRef = savedStateLoaded
        val readyWhenEdited = deferredRef.isCompleted
        lastSave = viewModelScope.launch {
            saveLock.withLock {
                if (!readyWhenEdited || !deferredRef.await()) {
                    saveSucceeded = false
                    if (_appState.value == next) {
                        _appState.value = previous
                    }
                    showError("Сохранённые профили не загружены. Файл оставлен без изменений.")
                    return@withLock
                }
                try {
                    withContext(Dispatchers.IO) { store.saveState(next) }
                    saveSucceeded = true
                    onSaved?.invoke()
                } catch (e: Exception) {
                    saveSucceeded = false
                    if (_appState.value == next) {
                        _appState.value = previous
                    }
                    val msg = LogRedactor.redact(e.message ?: "Не удалось сохранить настройки.")
                    VpnEngineBus.appendLog("Ошибка сохранения: $msg")
                    _transient.update { it.copy(errorDialog = msg) }
                }
            }
        }
    }

    private fun updateAppState(
        onSaved: (() -> Unit)? = null,
        transform: (AppState) -> AppState,
    ): AppState {
        val previous = _appState.value
        val next = transform(previous).normalizedSelection()
        _appState.value = next
        persistState(previous, next, onSaved)
        return next
    }

    /**
     * Однократный импорт setup-bundle.json из getExternalFilesDir("import").
     * Файл немедленно затирается и удаляется после чтения (даже при ошибке),
     * а содержимое всегда показывается пользователю на подтверждение на всех версиях Android.
     */
    fun checkOneShotProvisioningImport() {
        if (provisioningJob?.isActive == true) {
            provisioningRequeue.set(true)
            return
        }
        provisioningJob = viewModelScope.launch {
            try {
                val loadedOk = savedStateLoaded.await()
                val importDir = app.getExternalFilesDir("import") ?: return@launch
                val bundleFile = File(importDir, ONE_SHOT_BUNDLE_NAME)
                if (!bundleFile.isFile) return@launch
                val rawText = withContext(Dispatchers.IO) {
                    try {
                        if (bundleFile.length() > MAX_IMPORT_BYTES.toLong()) {
                            null
                        } else {
                            bundleFile.readText(Charsets.UTF_8)
                        }
                    } catch (_: Exception) {
                        null
                    } finally {
                        shredAndDelete(bundleFile, importDir)
                    }
                }

                if (!loadedOk) {
                    showError("Хранилище не загружено; setup-bundle.json удалён без применения.")
                    return@launch
                }
                if (rawText == null) {
                    showError("Не удалось прочитать setup-bundle.json (файл удалён).")
                    return@launch
                }

                handleIncomingSharedOrDeepLink(rawText)
            } finally {
                provisioningJob = null
                if (provisioningRequeue.getAndSet(false)) {
                    checkOneShotProvisioningImport()
                }
            }
        }
    }

    fun handleImportedText(rawText: String, sourceLabel: String = "файл") {
        viewModelScope.launch {
            if (!savedStateLoaded.await()) return@launch
            if (isEngineBusy()) {
                showError("Отключите VPN перед импортом профилей или настроек.")
                return@launch
            }
            applyImportedText(rawText, sourceLabel)
        }
    }

    private fun applyImportedText(rawText: String, sourceLabel: String) {
        if (isEngineBusy()) {
            showError("Отключите VPN перед импортом профилей или настроек.")
            return
        }
        val trimmed = rawText.trim()
        if (trimmed.isEmpty()) {
            showError("Пустой файл или текст импорта.")
            return
        }

        if (BundleCodec.isBundleText(trimmed)) {
            try {
                val bundle = BundleCodec.parse(trimmed)
                val previous = _appState.value
                val (applied, added) = previous.applyBundle(bundle)
                val nextState = applied.normalizedSelection()
                _appState.value = nextState
                persistState(previous, nextState) { notifyServiceReloadAutoPause() }

                val summary = buildString {
                    append("Импорт из $sourceLabel завершён.\n")
                    append("Добавлено новых профилей: $added.\n")
                    append("Всего профилей: ${nextState.profiles.size}.\n")
                    append("Правил маршрутизации: ${nextState.settings.routes.rules.size}.")
                }
                VpnEngineBus.appendLog("Импортирована конфигурация из $sourceLabel (+$added профилей).")
                _transient.update {
                    it.copy(
                        pendingImportProfilesCount = bundle.profiles.size,
                        activeDialog = ActiveDialog.ImportBundlePreview(summary),
                    )
                }
            } catch (e: Exception) {
                showError(e.message ?: "Неверный файл конфигурации VIP VPN.")
            }
            return
        }

        try {
            val incoming = ProfileParser.parseList(trimmed)
            val strict = _appState.value.settings.strict
            for (p in incoming) {
                ProfileParser.parse(p.key).checkSecurity(strict)
            }
            val previous = _appState.value
            val (nextState, added) = previous.merge(incoming)
            val normalized = nextState.normalizedSelection()
            _appState.value = normalized
            persistState(previous, normalized)
            val msg = "Импортировано профилей: $added (всего в файле: ${incoming.size})."
            VpnEngineBus.appendLog("Импорт из $sourceLabel: +$added профилей.")
            _transient.update {
                it.copy(
                    bannerNotice = LogRedactor.redact(msg),
                    activeDialog = ActiveDialog.None,
                )
            }
        } catch (e: Exception) {
            showError(e.message ?: "Не удалось распознать ключи из $sourceLabel.")
        }
    }

    fun handleIncomingSharedOrDeepLink(rawText: String) {
        viewModelScope.launch {
            if (!savedStateLoaded.await()) return@launch
            if (isEngineBusy()) {
                showError("Отключите VPN перед импортом профилей или настроек.")
                return@launch
            }
            val trimmed = rawText.trim()
            if (trimmed.startsWith("https://", ignoreCase = true) && !BundleCodec.isBundleText(trimmed)) {
                _transient.update {
                    it.copy(
                        activeDialog = ActiveDialog.AddProfile(
                            initialTab = com.mistmanager.vipvpn.ui.AddTab.Subscription,
                            prefillText = trimmed,
                        ),
                    )
                }
                return@launch
            }
            val incoming = try {
                IncomingImport.preview(trimmed, _appState.value.settings.strict)
            } catch (e: Exception) {
                showError(e.message ?: "Не удалось проверить входящий профиль или конфигурацию VIP VPN.")
                return@launch
            }
            val requestId = ++importId
            pendingImport = incoming
            _transient.update {
                it.copy(
                    activeDialog = ActiveDialog.ImportBundlePreview(
                        LogRedactor.redact(incoming.summary),
                        requestId,
                    ),
                    pendingImportProfilesCount = incoming.count,
                )
            }
        }
    }

    override fun onConfirmImport(requestId: Long) {
        val preview = _transient.value.activeDialog as? ActiveDialog.ImportBundlePreview ?: return
        if (preview.requestId != requestId || importId != requestId) return
        if (isEngineBusy()) {
            onDismissDialog()
            showError("Отключите VPN перед импортом профилей или настроек.")
            return
        }
        val incoming = pendingImport ?: return
        onDismissDialog()
        applyImportedText(incoming.text, "входящего запроса")
    }

    override fun onHandleIncomingImport(rawText: String) {
        handleIncomingSharedOrDeepLink(rawText)
    }

    fun showError(message: String) {
        _transient.update { it.copy(errorDialog = LogRedactor.redact(message)) }
    }

    fun showNotice(message: String) {
        _transient.update { it.copy(bannerNotice = LogRedactor.redact(message)) }
    }

    override fun onSelectProfile(index: Int) {
        val count = _appState.value.profiles.size
        if (index !in 0 until count || index == _appState.value.selected) return
        updateAppState { it.copy(selected = index) }
    }

    fun refreshUsageAccess() {
        val granted = UsageAccess.hasPermission(app)
        val changed = granted != _transient.value.hasUsageAccess
        _transient.update { current ->
            if (current.hasUsageAccess == granted) current else current.copy(hasUsageAccess = granted)
        }
        if (changed) notifyServiceReloadAutoPause()
    }

    private fun notifyServiceReloadAutoPause() {
        if (!isActiveVpnStatus(VpnEngineBus.status.value)) return
        runCatching {
            app.startService(VipVpnService.reloadAutoPauseIntent(app))
        }
    }

    override fun onToggleConnect() {
        val status = VpnEngineBus.status.value
        if (isActiveVpnStatus(status)) {
            _effects.trySend(UiEffect.StopVpn)
            return
        }

        if (_transient.value.storageLoadFailed) {
            showError("Сохранённые профили не загружены. Повторите загрузку или сбросьте хранилище.")
            return
        }

        val state = _appState.value
        val profile = state.current()
        if (profile == null) {
            showError("Сначала добавьте профиль подключения.")
            return
        }
        try {
            ProfileParser.parse(profile.key).checkSecurity(state.settings.strict)
        } catch (e: Exception) {
            showError(e.message ?: "Профиль не прошёл проверку защиты.")
            return
        }
        viewModelScope.launch {
            lastSave?.join()
            val loadedOk = savedStateLoaded.await()
            if (!loadedOk) {
                showError("Сохранённые профили не загружены.")
                return@launch
            }
            if (!saveSucceeded) {
                showError("Не удалось сохранить последние изменения. Повторите попытку.")
                return@launch
            }
            if (state != _appState.value) {
                showError("Список профилей изменился. Нажмите «Старт» ещё раз.")
                return@launch
            }
            _effects.trySend(UiEffect.RequestStartVpn(state.selected))
        }
    }

    override fun onTestProfile(index: Int) {
        if (_transient.value.testingIndex != null) return
        val state = _appState.value
        val profile = state.profiles.getOrNull(index) ?: return
        val settings = state.settings

        _transient.update {
            it.copy(
                testingIndex = index,
                bannerNotice = LogRedactor.redact("Проверка «${profile.name}»…"),
            )
        }
        VpnEngineBus.appendLog("Запуск проверки профиля «${profile.name}»…")

        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    VipVpnService.testProfileStandalone(app, profile, settings)
                }
            }
            result.onSuccess { ms ->
                VpnEngineBus.setProfilePing(index, ms)
                VpnEngineBus.appendLog("Проверка «${profile.name}»: $ms мс (HTTPS OK).")
                _transient.update {
                    it.copy(
                        testingIndex = null,
                        bannerNotice = LogRedactor.redact("«${profile.name}»: $ms мс"),
                    )
                }
            }.onFailure { err ->
                val msg = LogRedactor.redact(err.message ?: "Нет ответа HTTPS через VPN.")
                VpnEngineBus.appendLog("Проверка «${profile.name}»: $msg")
                _transient.update {
                    it.copy(
                        testingIndex = null,
                        errorDialog = LogRedactor.redact("«${profile.name}»: $msg"),
                    )
                }
            }
        }
    }

    override fun onDeleteProfile(index: Int) {
        val state = _appState.value
        val removed = state.profiles.getOrNull(index) ?: return
        val activeIdx = VpnEngineBus.activeProfileIndex.value
        val curStatus = VpnEngineBus.status.value
        val isTargetActive = activeIdx == index || (curStatus is VpnStatus.Connected && curStatus.profileIndex == index)
        if (isTargetActive && isActiveVpnStatus(curStatus)) {
            _effects.trySend(UiEffect.StopVpn)
        } else if (curStatus is VpnStatus.Connected && curStatus.profileIndex > index) {
            val nextIdx = curStatus.profileIndex - 1
            VpnEngineBus.setStatus(
                curStatus.copy(profileIndex = nextIdx),
                VpnEngineBus.statusText.value,
                nextIdx,
            )
        }
        VpnEngineBus.shiftPingsAfterDelete(index)
        updateAppState { current ->
            val nextProfiles = current.profiles.toMutableList().apply { removeAt(index) }
            val nextSelected = when {
                nextProfiles.isEmpty() -> 0
                current.selected == index -> index.coerceAtMost(nextProfiles.lastIndex)
                current.selected > index -> current.selected - 1
                else -> current.selected
            }
            val nextReserve = current.settings.reserve?.let { res ->
                val stillExists = nextProfiles.any { p ->
                    p.identity().map { it.toInt() and 0xFF } == res
                }
                if (stillExists) res else null
            }
            current.copy(
                profiles = nextProfiles,
                selected = nextSelected,
                settings = current.settings.copy(reserve = nextReserve),
            )
        }
        VpnEngineBus.appendLog("Удалён профиль «${removed.name}».")
    }

    override fun onMoveProfile(index: Int, delta: Int) {
        val list = _appState.value.profiles
        val target = index + delta
        if (index !in list.indices || target !in list.indices) return
        VpnEngineBus.shiftPingsAfterMove(index, target)
        fun mapIndex(cur: Int): Int = when {
            cur == index -> target
            index < target && cur in (index + 1)..target -> cur - 1
            target < index && cur in target until index -> cur + 1
            else -> cur
        }
        val curStatus = VpnEngineBus.status.value
        val curActive = VpnEngineBus.activeProfileIndex.value
        val nextActive = curActive?.let(::mapIndex)
        if (curStatus is VpnStatus.Connected) {
            val nextProfileIdx = mapIndex(curStatus.profileIndex)
            if (nextProfileIdx != curStatus.profileIndex || nextActive != curActive) {
                VpnEngineBus.setStatus(
                    curStatus.copy(profileIndex = nextProfileIdx),
                    VpnEngineBus.statusText.value,
                    nextActive ?: nextProfileIdx,
                )
            }
        } else if (nextActive != curActive) {
            VpnEngineBus.setStatus(curStatus, VpnEngineBus.statusText.value, nextActive)
        }
        updateAppState { current ->
            val nextProfiles = current.profiles.toMutableList()
            val item = nextProfiles.removeAt(index)
            nextProfiles.add(target, item)
            val nextSelected = mapIndex(current.selected)
            current.copy(profiles = nextProfiles, selected = nextSelected)
        }
    }

    override fun onAddProfileFromKey(key: String, name: String): String? {
        if (isEngineBusy()) {
            return "Отключите VPN перед добавлением профилей."
        }
        val trimmedKey = key.trim()
        if (trimmedKey.isEmpty()) {
            return "Вставьте ключ подключения."
        }
        if (BundleCodec.isBundleText(trimmedKey)) {
            return try {
                val bundle = BundleCodec.parse(trimmedKey)
                val previous = _appState.value
                val (applied, added) = previous.applyBundle(bundle)
                val nextState = applied.normalizedSelection()
                _appState.value = nextState
                persistState(previous, nextState) { notifyServiceReloadAutoPause() }
                VpnEngineBus.appendLog("Импортирована конфигурация из буфера (+$added профилей).")
                _transient.update {
                    it.copy(
                        activeDialog = ActiveDialog.None,
                        bannerNotice = "Импортировано профилей: $added",
                    )
                }
                null
            } catch (e: Exception) {
                LogRedactor.redact(e.message ?: "Неверный файл конфигурации VIP VPN.")
            }
        }
        val isWireGuard = trimmedKey.startsWith("[interface]", ignoreCase = true)
        val isMultiLine = !isWireGuard && trimmedKey.contains('\n')
        val isLikelyBase64List = !isWireGuard && !trimmedKey.contains("://")
        if (isMultiLine || isLikelyBase64List) {
            return try {
                val incoming = ProfileParser.parseList(trimmedKey)
                val strict = _appState.value.settings.strict
                for (p in incoming) {
                    ProfileParser.parse(p.key).checkSecurity(strict)
                }
                val previous = _appState.value
                val (nextState, added) = previous.merge(incoming)
                val normalized = nextState.normalizedSelection()
                _appState.value = normalized
                persistState(previous, normalized)
                VpnEngineBus.appendLog("Добавлено профилей из списка: +$added (всего: ${incoming.size}).")
                _transient.update {
                    it.copy(
                        activeDialog = ActiveDialog.None,
                        bannerNotice = "Добавлено профилей: $added (всего в списке: ${incoming.size})",
                    )
                }
                null
            } catch (e: Exception) {
                LogRedactor.redact(e.message ?: "Не удалось разобрать список ключей.")
            }
        }

        val endpoint = try {
            ProfileParser.parse(trimmedKey).also {
                it.checkSecurity(_appState.value.settings.strict)
            }
        } catch (e: Exception) {
            return LogRedactor.redact(e.message ?: "Не удалось разобрать ключ.")
        }
        val finalName = name.trim().ifEmpty { endpoint.title }
        val profile = Profile(name = finalName, key = trimmedKey)
        return try {
            val previous = _appState.value
            val (nextState, added) = previous.merge(listOf(profile))
            val normalized = nextState.normalizedSelection()
            _appState.value = normalized
            persistState(previous, normalized)
            VpnEngineBus.appendLog(
                if (added > 0) "Добавлен профиль «$finalName»." else "Выбран существующий профиль «$finalName».",
            )
            _transient.update { it.copy(activeDialog = ActiveDialog.None) }
            null
        } catch (e: Exception) {
            LogRedactor.redact(e.message ?: "Не удалось добавить профиль.")
        }
    }

    override fun onUpdateProfile(index: Int, key: String, name: String): String? {
        if (isEngineBusy()) {
            return "Отключите VPN перед изменением профиля."
        }
        val current = _appState.value
        val existing = current.profiles.getOrNull(index) ?: return "Профиль не найден."
        val trimmedKey = key.trim().ifEmpty { existing.key }
        val endpoint = try {
            ProfileParser.parse(trimmedKey).also {
                it.checkSecurity(current.settings.strict)
            }
        } catch (e: Exception) {
            return LogRedactor.redact(e.message ?: "Не удалось разобрать ключ.")
        }
        val finalName = name.trim().ifEmpty { endpoint.title }
        val updatedProfile = Profile(name = finalName, key = trimmedKey)
        updateAppState { state ->
            val nextList = state.profiles.toMutableList()
            nextList[index] = updatedProfile
            val oldReserve = state.settings.reserve
            val nextReserve = if (oldReserve != null &&
                existing.identity().map { it.toInt() and 0xFF } == oldReserve
            ) {
                updatedProfile.identity().map { it.toInt() and 0xFF }
            } else {
                oldReserve
            }
            state.copy(
                profiles = nextList,
                settings = state.settings.copy(reserve = nextReserve),
            )
        }
        VpnEngineBus.appendLog("Обновлён профиль «$finalName».")
        _transient.update { it.copy(activeDialog = ActiveDialog.None) }
        return null
    }

    private fun readClipboardText(): String? {
        val cm = app.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return null
        val clip = cm.primaryClip ?: return null
        if (clip.itemCount == 0) return null
        return clip.getItemAt(0).coerceToText(app)?.toString()
    }

    override fun onPasteFromClipboard(): String? = readClipboardText()

    override fun onImportSubscription(url: String) {
        if (_transient.value.loadingSubscription) return
        val requestStatus = VpnEngineBus.status.value
        val auth = try {
            requestStatus.requestProxyAuth()
        } catch (e: Exception) {
            showError(e.message ?: "Дождитесь подключения VPN и повторите загрузку.")
            return
        }
        activeSubAuth.set(auth)
        _transient.update { it.copy(loadingSubscription = true) }
        viewModelScope.launch {
            val result = try {
                withContext(Dispatchers.IO) {
                    runCatching {
                        SubscriptionClient.fetch(
                            link = url,
                            proxyPort = auth?.first,
                            proxyToken = auth?.second,
                            activeConnection = activeSubConn,
                            isCancelled = { requestRouteChanged(auth) },
                        )
                    }
                }
            } finally {
                activeSubConn.set(null)
                activeSubAuth.set(null)
            }
            result.onSuccess { incoming ->
                try {
                    val strict = _appState.value.settings.strict
                    for (p in incoming) {
                        ProfileParser.parse(p.key).checkSecurity(strict)
                    }
                    val previous = _appState.value
                    val (nextState, added) = previous.merge(incoming)
                    val normalized = nextState.normalizedSelection()
                    _appState.value = normalized
                    persistState(previous, normalized)
                    VpnEngineBus.appendLog("Подписка загружена: +$added профилей.")
                    _transient.update {
                        it.copy(
                            loadingSubscription = false,
                            activeDialog = ActiveDialog.None,
                            bannerNotice = LogRedactor.redact("Добавлено из подписки: $added"),
                        )
                    }
                } catch (e: Exception) {
                    _transient.update {
                        it.copy(
                            loadingSubscription = false,
                            errorDialog = LogRedactor.redact(e.message ?: "Профили из подписки не прошли проверку."),
                        )
                    }
                }
            }.onFailure { err ->
                _transient.update {
                    it.copy(
                        loadingSubscription = false,
                        errorDialog = LogRedactor.redact(err.message ?: "Не удалось загрузить подписку."),
                    )
                }
            }
        }
    }

    override fun onOpenFileImport() {
        if (isEngineBusy()) {
            showError("Отключите VPN перед импортом профилей или настроек.")
            return
        }
        _effects.trySend(UiEffect.OpenFileImport)
    }

    override fun onOpenQrImageImport() {
        if (isEngineBusy()) {
            showError("Отключите VPN перед импортом профилей или настроек.")
            return
        }
        _effects.trySend(UiEffect.OpenQrImageImport)
    }

    override fun onExportSettings() {
        try {
            val json = BundleCodec.exportSettings(_appState.value.settings)
            _effects.trySend(UiEffect.ExportJson("vip-vpn-settings.json", json))
        } catch (e: Exception) {
            showError(e.message ?: "Ошибка экспорта настроек.")
        }
    }

    override fun onExportFullBundle() {
        try {
            val state = _appState.value
            val json = BundleCodec.exportBundle(state.settings, state.profiles)
            _effects.trySend(UiEffect.ExportJson("vip-vpn-bundle.json", json))
        } catch (e: Exception) {
            showError(e.message ?: "Ошибка экспорта конфигурации.")
        }
    }

    override fun onSaveSettings(settings: Settings): String? =
        saveSettingsInternal(settings, autoDetectIfEmpty = false)

    fun onSaveSettings(settings: Settings, autoDetectIfEmpty: Boolean): String? =
        saveSettingsInternal(settings, autoDetectIfEmpty)

    private fun saveSettingsInternal(settings: Settings, autoDetectIfEmpty: Boolean): String? {
        return try {
            settings.validate()
            val profiles = _appState.value.profiles
            val keptReserve = settings.reserve?.takeIf { res ->
                profiles.any { p -> p.identity().map { it.toInt() and 0xFF } == res }
            }
            val normalized = settings.copy(reserve = keptReserve)
            if (autoDetectIfEmpty && normalized.autoPause && normalized.autoPausePackages.isEmpty()) {
                val deferredRef = savedStateLoaded
                val readyWhenEdited = deferredRef.isCompleted
                lastSave = viewModelScope.launch {
                    val apps = withContext(Dispatchers.IO) { loadInstalledAppsInternal() }
                    val detected = RussianAppsPreset.detectInstalledRussianApps(
                        apps.map { it.packageName },
                    ).take(512)
                    _transient.update { cur ->
                        if (cur.installedApps.isEmpty() && apps.isNotEmpty()) {
                            cur.copy(installedApps = apps)
                        } else {
                            cur
                        }
                    }
                    val withDetected = normalized.copy(autoPausePackages = detected)
                    try {
                        withDetected.validate()
                    } catch (e: Exception) {
                        showError(e.message ?: "Некорректный список приложений для автопаузы.")
                        return@launch
                    }
                    saveLock.withLock {
                        if (!readyWhenEdited || !deferredRef.await()) {
                            saveSucceeded = false
                            showError("Сохранённые профили не загружены. Файл оставлен без изменений.")
                            return@withLock
                        }
                        val previous = _appState.value
                        val next = previous.copy(settings = withDetected).normalizedSelection()
                        _appState.value = next
                        try {
                            withContext(Dispatchers.IO) { store.saveState(next) }
                            saveSucceeded = true
                            notifyServiceReloadAutoPause()
                            VpnEngineBus.appendLog("Настройки сохранены (автопауза: ${detected.size}).")
                            showNotice("Настройки сохранены.")
                        } catch (e: Exception) {
                            saveSucceeded = false
                            if (_appState.value == next) {
                                _appState.value = previous
                            }
                            val msg = LogRedactor.redact(e.message ?: "Не удалось сохранить настройки.")
                            VpnEngineBus.appendLog("Ошибка сохранения: $msg")
                            _transient.update { it.copy(errorDialog = msg) }
                        }
                    }
                }
                return null
            }
            updateAppState(onSaved = { notifyServiceReloadAutoPause() }) { it.copy(settings = normalized) }
            VpnEngineBus.appendLog("Настройки сохранены.")
            showNotice("Настройки сохранены.")
            null
        } catch (e: Exception) {
            LogRedactor.redact(e.message ?: "Неверные настройки.")
        }
    }

    override fun onOpenAlwaysOnVpnSettings() {
        _effects.trySend(UiEffect.OpenAlwaysOnVpnSettings)
    }

    override fun onOpenUsageAccessSettings() {
        _effects.trySend(UiEffect.OpenUsageAccessSettings)
    }

    override fun onResumeFromPause() {
        _effects.trySend(UiEffect.ResumeFromPause)
    }

    override fun onSaveAutoPausePackages(packages: List<String>) {
        val normalized = packages
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
            .sorted()
        val candidateSettings = _appState.value.settings.copy(autoPausePackages = normalized)
        try {
            candidateSettings.validate()
        } catch (e: Exception) {
            showError(e.message ?: "Некорректный список приложений для автопаузы.")
            return
        }
        updateAppState(onSaved = { notifyServiceReloadAutoPause() }) { current ->
            current.copy(settings = current.settings.copy(autoPausePackages = normalized))
        }
        VpnEngineBus.appendLog("Автопауза: сохранено приложений — ${normalized.size}.")
        _transient.update {
            it.copy(
                activeDialog = ActiveDialog.Settings,
                bannerNotice = LogRedactor.redact("Приложений для автопаузы: ${normalized.size}"),
            )
        }
    }

    private fun loadInstalledAppsInternal(): List<InstalledAppInfo> {
        val pm = app.packageManager
        val selfPkg = app.packageName
        return runCatching {
            pm.getInstalledApplications(0)
                .asSequence()
                .filter { it.packageName != selfPkg }
                .map { info ->
                    val label = runCatching {
                        pm.getApplicationLabel(info).toString()
                    }.getOrDefault(info.packageName)
                    val isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                    InstalledAppInfo(
                        packageName = info.packageName,
                        label = label,
                        isSystem = isSystem,
                    )
                }
                .sortedWith(compareBy<InstalledAppInfo> { it.isSystem }.thenBy { it.label.lowercase() })
                .toList()
        }.getOrDefault(emptyList())
    }

    override fun onLoadInstalledApps() {
        viewModelScope.launch {
            val apps = withContext(Dispatchers.IO) { loadInstalledAppsInternal() }
            _transient.update { it.copy(installedApps = apps) }
        }
    }

    override fun onCopyLogs() {
        val text = VpnEngineBus.logs.value.joinToString("\n")
        _effects.trySend(UiEffect.CopyText("VIP VPN Logs", text))
        showNotice("Журнал скопирован.")
    }

    override fun onClearLogs() {
        VpnEngineBus.clearLogs()
    }

    override fun onOpenDialog(dialog: ActiveDialog) {
        _transient.update { it.copy(activeDialog = dialog) }
    }

    override fun onDismissDialog() {
        pendingImport = null
        _transient.update { it.copy(activeDialog = ActiveDialog.None) }
    }

    override fun onDismissError() {
        _transient.update { it.copy(errorDialog = null) }
        if (VpnEngineBus.status.value is VpnStatus.Error) {
            VpnEngineBus.setStatus(VpnStatus.Disconnected, "Отключено", null)
        }
    }

    override fun onClearErrorStatus() {
        if (VpnEngineBus.status.value is VpnStatus.Error) {
            VpnEngineBus.setStatus(VpnStatus.Disconnected, "Отключено", null)
        }
    }

    override fun onDismissNotice() {
        _transient.update { it.copy(bannerNotice = null) }
    }

    override fun onShareOrOpenLink(url: String) {
        _effects.trySend(UiEffect.OpenUrl(url))
    }

    private fun requestRouteChanged(auth: Pair<Int, String>?): Boolean =
        runCatching { VpnEngineBus.status.value.requestProxyAuth() != auth }.getOrDefault(true)

    override fun onCheckUpdate(silent: Boolean) {
        val current = _transient.value.updateState
        if (silent && (current !is UpdateUiState.Idle || VpnEngineBus.status.value !is VpnStatus.Connected)) return
        if (current is UpdateUiState.Checking || current is UpdateUiState.Downloading) return
        val requestStatus = VpnEngineBus.status.value
        val auth = try {
            requestStatus.requestProxyAuth()
        } catch (e: Exception) {
            if (!silent) {
                val msg = LogRedactor.redact(e.message ?: "Дождитесь подключения VPN и повторите проверку.")
                _transient.update {
                    it.copy(
                        updateState = UpdateUiState.Error(msg),
                        activeDialog = ActiveDialog.Update,
                    )
                }
            }
            return
        }
        activeUpdateCheckAuth.set(auth)
        if (!silent) {
            _transient.update {
                it.copy(
                    updateState = UpdateUiState.Checking,
                    activeDialog = ActiveDialog.Update,
                )
            }
        } else {
            _transient.update { it.copy(updateState = UpdateUiState.Checking) }
        }
        viewModelScope.launch {
            val result = try {
                withContext(Dispatchers.IO) {
                    runCatching {
                        UpdateManager.check(
                            currentVersion = BuildConfig.VERSION_NAME,
                            proxyPort = auth?.first,
                            proxyToken = auth?.second,
                            activeConnection = activeUpdateCheckConn,
                            isCancelled = { requestRouteChanged(auth) },
                        )
                    }
                }
            } finally {
                activeUpdateCheckConn.set(null)
                activeUpdateCheckAuth.set(null)
            }
            result.onSuccess { check ->
                when (check) {
                    is UpdateManager.UpdateCheckResult.UpToDate -> {
                        _transient.update {
                            it.copy(updateState = UpdateUiState.UpToDate(check.latestVersion))
                        }
                        if (!silent) {
                            VpnEngineBus.appendLog("Обновление: установлена актуальная версия ${BuildConfig.VERSION_NAME}.")
                        }
                    }
                    is UpdateManager.UpdateCheckResult.Available -> {
                        _transient.update {
                            it.copy(
                                updateState = UpdateUiState.Available(check.release),
                                activeDialog = if (silent) it.activeDialog else ActiveDialog.Update,
                            )
                        }
                        VpnEngineBus.appendLog("Доступно обновление VIP VPN ${check.release.version}.")
                    }
                }
            }.onFailure { err ->
                val msg = LogRedactor.redact(err.message ?: "Не удалось проверить обновления.")
                if (silent) {
                    _transient.update { it.copy(updateState = UpdateUiState.Idle) }
                } else {
                    VpnEngineBus.appendLog("Ошибка проверки обновлений: $msg")
                    _transient.update { it.copy(updateState = UpdateUiState.Error(msg)) }
                }
            }
        }
    }

    override fun onStartUpdateDownload() {
        val release = when (val st = _transient.value.updateState) {
            is UpdateUiState.Available -> st.release
            else -> return
        }
        val requestStatus = VpnEngineBus.status.value
        val auth = try {
            requestStatus.requestProxyAuth()
        } catch (e: Exception) {
            _transient.update {
                it.copy(updateState = UpdateUiState.Error(e.message ?: "Дождитесь подключения VPN."))
            }
            return
        }
        updateDownloadCancelled.set(false)
        activeUpdateDownloadAuth.set(auth)
        _transient.update {
            it.copy(
                updateState = UpdateUiState.Downloading(release, 0L, release.sizeBytes),
                activeDialog = ActiveDialog.Update,
            )
        }
        updateDownloadJob = viewModelScope.launch {
            var lastEmitMs = 0L
            try {
                val apkFile = withContext(Dispatchers.IO) {
                    UpdateManager.downloadVerified(
                        release = release,
                        cacheDir = app.cacheDir,
                        currentVersion = BuildConfig.VERSION_NAME,
                        proxyPort = auth?.first,
                        proxyToken = auth?.second,
                        activeConnection = activeUpdateDownloadConn,
                        apkVerifier = { file -> UpdateManager.verifyApkSignatureAndMeta(app, file) },
                        onProgress = { done, total ->
                            val now = System.currentTimeMillis()
                            if (now - lastEmitMs >= 150L || (total > 0L && done >= total)) {
                                lastEmitMs = now
                                _transient.update { st ->
                                    if (st.updateState is UpdateUiState.Downloading) {
                                        st.copy(updateState = UpdateUiState.Downloading(release, done, total))
                                    } else {
                                        st
                                    }
                                }
                            }
                        },
                        isCancelled = { updateDownloadCancelled.get() || requestRouteChanged(auth) },
                    )
                }
                VpnEngineBus.appendLog("Обновление ${release.version} скачано и проверено.")
                _transient.update {
                    it.copy(
                        updateState = UpdateUiState.ReadyToInstall(release, apkFile.absolutePath),
                        activeDialog = ActiveDialog.Update,
                    )
                }
                if (isActiveVpnStatus(VpnEngineBus.status.value)) {
                    showNotice("Нажмите «Установить»: VPN будет остановлен для обновления.")
                } else {
                    _effects.trySend(UiEffect.InstallApk(apkFile.absolutePath))
                }
            } catch (e: CancellationException) {
                if (updateDownloadCancelled.get()) {
                    _transient.update { st ->
                        if (st.updateState is UpdateUiState.Downloading) {
                            st.copy(updateState = UpdateUiState.Available(release))
                        } else {
                            st
                        }
                    }
                }
                throw e
            } catch (err: Exception) {
                if (updateDownloadCancelled.get()) {
                    _transient.update { st ->
                        if (st.updateState is UpdateUiState.Downloading) {
                            st.copy(updateState = UpdateUiState.Available(release))
                        } else {
                            st
                        }
                    }
                } else {
                    val msg = LogRedactor.redact(err.message ?: "Не удалось загрузить обновление.")
                    VpnEngineBus.appendLog("Ошибка загрузки обновления: $msg")
                    _transient.update { it.copy(updateState = UpdateUiState.Error(msg)) }
                }
            } finally {
                activeUpdateDownloadConn.set(null)
                activeUpdateDownloadAuth.set(null)
                updateDownloadJob = null
            }
        }
    }

    override fun onCancelUpdateDownload() {
        val currentRelease = (_transient.value.updateState as? UpdateUiState.Downloading)?.release
        updateDownloadCancelled.set(true)
        if (currentRelease != null) {
            _transient.update { it.copy(updateState = UpdateUiState.Available(currentRelease)) }
        }
        val conn = activeUpdateDownloadConn.getAndSet(null)
        if (conn != null) {
            viewModelScope.launch(Dispatchers.IO) {
                runCatching { conn.disconnect() }
            }
        }
        updateDownloadJob?.cancel()
        updateDownloadJob = null
    }

    override fun onInstallDownloadedUpdate() {
        val st = _transient.value.updateState as? UpdateUiState.ReadyToInstall ?: return
        val apkFile = File(st.apkPath)
        if (!apkFile.isFile) {
            onDownloadedApkMissing()
            return
        }
        if (isActiveVpnStatus(VpnEngineBus.status.value)) {
            _effects.trySend(UiEffect.StopVpn)
        }
        _effects.trySend(UiEffect.InstallApk(st.apkPath))
    }

    fun onDownloadedApkMissing() {
        val st = _transient.value.updateState as? UpdateUiState.ReadyToInstall ?: return
        _transient.update { it.copy(updateState = UpdateUiState.Available(st.release)) }
        showNotice("Файл обновления был очищен системой. Скачайте его снова.")
    }

    private fun shredAndDelete(file: File, rootDir: File) {
        try {
            val rootCanonical = rootDir.canonicalPath
            val fileCanonical = file.canonicalPath
            val prefix = if (rootCanonical.endsWith(File.separator)) rootCanonical else "$rootCanonical${File.separator}"
            if (fileCanonical.startsWith(prefix) && file.isFile) {
                val len = file.length()
                val overwriteLen = len.coerceAtMost(MAX_IMPORT_BYTES.toLong())
                if (overwriteLen > 0L) {
                    val noise = ByteArray(overwriteLen.toInt().coerceAtMost(4096))
                    SecureRandom().nextBytes(noise)
                    RandomAccessFile(file, "rws").use { raf ->
                        raf.seek(0L)
                        var remaining = overwriteLen
                        while (remaining > 0L) {
                            val chunk = remaining.coerceAtMost(noise.size.toLong()).toInt()
                            raf.write(noise, 0, chunk)
                            remaining -= chunk
                        }
                    }
                    Arrays.fill(noise, 0.toByte())
                }
            }
        } catch (_: Exception) {
            // Proceed to delete regardless.
        } finally {
            file.delete()
        }
    }

    companion object {
        private const val ONE_SHOT_BUNDLE_NAME = "setup-bundle.json"
        private const val MAX_IMPORT_BYTES = 1024 * 1024
    }
}
