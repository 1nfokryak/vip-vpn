package com.mistmanager.vipvpn

import android.app.Application
import android.content.pm.ApplicationInfo
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.mistmanager.vipvpn.core.AppState
import com.mistmanager.vipvpn.core.BundleCodec
import com.mistmanager.vipvpn.core.Profile
import com.mistmanager.vipvpn.core.ProfileParser
import com.mistmanager.vipvpn.core.Settings
import com.mistmanager.vipvpn.core.SubscriptionClient
import com.mistmanager.vipvpn.core.UpdateManager
import com.mistmanager.vipvpn.engine.UsageAccess
import com.mistmanager.vipvpn.engine.VipVpnService
import com.mistmanager.vipvpn.engine.VpnEngineBus
import com.mistmanager.vipvpn.ui.ActiveDialog
import com.mistmanager.vipvpn.ui.AddTab
import com.mistmanager.vipvpn.ui.InstalledAppInfo
import com.mistmanager.vipvpn.ui.ProfileRowInfo
import com.mistmanager.vipvpn.ui.UiActions
import com.mistmanager.vipvpn.ui.UiState
import com.mistmanager.vipvpn.ui.UpdateUiState
import com.mistmanager.vipvpn.ui.VpnStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream
import java.security.SecureRandom
import java.util.Arrays
import java.util.concurrent.atomic.AtomicBoolean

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
)

class MainViewModel(application: Application) : AndroidViewModel(application), UiActions {
    private val app = application as VipVpnApp
    private val store = app.store

    private val _appState = MutableStateFlow(AppState())
    private val _transient = MutableStateFlow(TransientUiState())
    private val _effects = Channel<UiEffect>(Channel.BUFFERED)
    val effects = _effects.receiveAsFlow()

    private var updateDownloadJob: Job? = null
    private val updateDownloadCancelled = AtomicBoolean(false)

    var clipboardReader: (() -> String?) = { null }

    val uiState: StateFlow<UiState> = combine(
        _appState,
        _transient,
        VpnEngineBus.status,
        VpnEngineBus.statusText,
        combine(VpnEngineBus.logs, VpnEngineBus.profilePings) { logs, pings -> logs to pings },
    ) { appState, transient, status, statusText, (logs, pings) ->
        val reserveIdx = appState.reserveIndex()
        val meta = buildMap<Int, ProfileRowInfo>(appState.profiles.size) {
            appState.profiles.forEachIndexed { idx, profile ->
                val parsed = runCatching { ProfileParser.parse(profile.key) }.getOrNull()
                put(
                    idx,
                    ProfileRowInfo(
                        protocol = parsed?.protocol ?: "Ошибка",
                        pingMs = pings[idx],
                        warning = parsed?.warning,
                        isReserve = reserveIdx == idx,
                    ),
                )
            }
        }
        UiState(
            profiles = appState.profiles,
            profileMeta = meta,
            selectedIndex = appState.selected.coerceIn(0, (appState.profiles.size - 1).coerceAtLeast(0)),
            status = status,
            statusText = statusText,
            settings = appState.settings,
            logs = logs,
            activeDialog = transient.activeDialog,
            installedApps = transient.installedApps,
            hasUsageAccess = transient.hasUsageAccess,
            loadingSubscription = transient.loadingSubscription,
            testingIndex = transient.testingIndex,
            bannerNotice = transient.bannerNotice,
            errorDialog = transient.errorDialog,
            pendingImportProfilesCount = transient.pendingImportProfilesCount,
            updateState = transient.updateState,
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = UiState(),
    )

    init {
        loadSavedState()
        refreshUsageAccess()
        viewModelScope.launch(Dispatchers.IO) {
            UpdateManager.cleanupOldUpdates(app.cacheDir)
        }
        viewModelScope.launch {
            delay(3_000L)
            onCheckUpdate(silent = true)
        }
    }

    private fun loadSavedState() {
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
                _appState.value = loaded.normalizedSelection()
            } else {
                _transient.update {
                    it.copy(errorDialog = "Не удалось прочитать сохранённые профили.")
                }
            }
        }
    }

    private fun persistState(next: AppState, onSaved: (() -> Unit)? = null) {
        viewModelScope.launch(Dispatchers.IO) {
            try {
                store.saveState(next)
                onSaved?.invoke()
            } catch (e: Exception) {
                val msg = e.message ?: "Не удалось сохранить настройки."
                VpnEngineBus.appendLog("Ошибка сохранения: $msg")
                _transient.update { it.copy(errorDialog = msg) }
            }
        }
    }

    private fun updateAppState(
        onSaved: (() -> Unit)? = null,
        transform: (AppState) -> AppState,
    ): AppState {
        val next = transform(_appState.value).normalizedSelection()
        _appState.value = next
        persistState(next, onSaved)
        return next
    }

    /**
     * Однократный импорт setup-bundle.json из getExternalFilesDir("import").
     * Файл немедленно затирается и удаляется после чтения (даже при ошибке).
     */
    fun checkOneShotProvisioningImport() {
        val importDir = app.getExternalFilesDir("import") ?: return
        val bundleFile = File(importDir, ONE_SHOT_BUNDLE_NAME)
        if (!bundleFile.isFile) return

        viewModelScope.launch {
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
                    shredAndDelete(bundleFile)
                }
            }

            if (rawText == null) {
                _transient.update {
                    it.copy(errorDialog = "Не удалось прочитать setup-bundle.json (файл удалён).")
                }
                return@launch
            }

            handleImportedText(rawText, sourceLabel = "setup-bundle.json")
        }
    }

    fun handleImportedText(rawText: String, sourceLabel: String = "файл") {
        val trimmed = rawText.trim()
        if (trimmed.isEmpty()) {
            _transient.update { it.copy(errorDialog = "Пустой файл или текст импорта.") }
            return
        }

        if (BundleCodec.isBundleText(trimmed)) {
            try {
                val bundle = BundleCodec.parse(trimmed)
                val (applied, added) = _appState.value.applyBundle(bundle)
                val nextState = applied.normalizedSelection()
                _appState.value = nextState
                persistState(nextState)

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
                _transient.update {
                    it.copy(errorDialog = e.message ?: "Неверный файл конфигурации VIP VPN.")
                }
            }
            return
        }

        try {
            val incoming = ProfileParser.parseList(trimmed)
            val strict = _appState.value.settings.strict
            for (p in incoming) {
                ProfileParser.parse(p.key).checkSecurity(strict)
            }
            val (nextState, added) = _appState.value.merge(incoming)
            _appState.value = nextState.normalizedSelection()
            persistState(nextState.normalizedSelection())
            val msg = "Импортировано профилей: $added (всего в файле: ${incoming.size})."
            VpnEngineBus.appendLog("Импорт из $sourceLabel: +$added профилей.")
            _transient.update { it.copy(bannerNotice = msg, activeDialog = ActiveDialog.None) }
        } catch (e: Exception) {
            _transient.update {
                it.copy(errorDialog = e.message ?: "Не удалось распознать ключи из $sourceLabel.")
            }
        }
    }

    fun handleIncomingSharedOrDeepLink(rawText: String) {
        val trimmed = rawText.trim()
        if (trimmed.isEmpty()) return
        if (BundleCodec.isBundleText(trimmed)) {
            handleImportedText(trimmed, sourceLabel = "ссылка")
            return
        }
        val err = onAddProfileFromKey(trimmed, "")
        if (err != null) {
            _transient.update {
                it.copy(
                    activeDialog = ActiveDialog.AddProfile(
                        initialTab = AddTab.Paste,
                        prefillText = trimmed,
                    ),
                    bannerNotice = err,
                )
            }
        } else {
            _transient.update {
                it.copy(
                    activeDialog = ActiveDialog.None,
                    bannerNotice = "Профиль добавлен.",
                )
            }
        }
    }

    fun showError(message: String) {
        _transient.update { it.copy(errorDialog = message) }
    }

    fun showNotice(message: String) {
        _transient.update { it.copy(bannerNotice = message) }
    }

    override fun onSelectProfile(index: Int) {
        val count = _appState.value.profiles.size
        if (index !in 0 until count) return
        updateAppState { it.copy(selected = index) }
    }

    fun refreshUsageAccess() {
        val granted = UsageAccess.hasPermission(app)
        _transient.update { current ->
            if (current.hasUsageAccess == granted) current else current.copy(hasUsageAccess = granted)
        }
    }

    private fun notifyServiceReloadAutoPause() {
        val status = VpnEngineBus.status.value
        val activeOrPaused = status is VpnStatus.Connected ||
            status is VpnStatus.Connecting ||
            status is VpnStatus.Degraded ||
            status is VpnStatus.Paused
        if (!activeOrPaused) return
        runCatching {
            app.startService(VipVpnService.reloadAutoPauseIntent(app))
        }
    }

    override fun onToggleConnect() {
        val status = VpnEngineBus.status.value
        val active = status is VpnStatus.Connected ||
            status is VpnStatus.Connecting ||
            status is VpnStatus.Degraded ||
            status is VpnStatus.Paused

        if (active) {
            _effects.trySend(UiEffect.StopVpn)
            return
        }

        val state = _appState.value
        val profile = state.current()
        if (profile == null) {
            _transient.update { it.copy(errorDialog = "Сначала добавьте профиль подключения.") }
            return
        }
        try {
            ProfileParser.parse(profile.key).checkSecurity(state.settings.strict)
        } catch (e: Exception) {
            _transient.update { it.copy(errorDialog = e.message ?: "Профиль не прошёл проверку защиты.") }
            return
        }
        _effects.trySend(UiEffect.RequestStartVpn(state.selected))
    }

    override fun onTestProfile(index: Int) {
        if (_transient.value.testingIndex != null) return
        val state = _appState.value
        val profile = state.profiles.getOrNull(index) ?: return
        val settings = state.settings

        _transient.update { it.copy(testingIndex = index, bannerNotice = "Проверка «${profile.name}»…") }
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
                        bannerNotice = "«${profile.name}»: $ms мс",
                    )
                }
            }.onFailure { err ->
                val msg = err.message ?: "Нет ответа HTTPS через VPN."
                VpnEngineBus.appendLog("Проверка «${profile.name}»: $msg")
                _transient.update {
                    it.copy(
                        testingIndex = null,
                        errorDialog = "«${profile.name}»: $msg",
                    )
                }
            }
        }
    }

    override fun onDeleteProfile(index: Int) {
        val state = _appState.value
        val removed = state.profiles.getOrNull(index) ?: return
        val activeIdx = VpnEngineBus.activeProfileIndex.value
        if (activeIdx == index && VpnEngineBus.status.value is VpnStatus.Connected) {
            _effects.trySend(UiEffect.StopVpn)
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
        updateAppState { current ->
            val nextProfiles = current.profiles.toMutableList()
            val item = nextProfiles.removeAt(index)
            nextProfiles.add(target, item)
            val nextSelected = when (current.selected) {
                index -> target
                target -> index
                else -> current.selected
            }
            current.copy(profiles = nextProfiles, selected = nextSelected)
        }
    }

    override fun onAddProfileFromKey(key: String, name: String): String? {
        val trimmedKey = key.trim()
        val endpoint = try {
            ProfileParser.parse(trimmedKey).also {
                it.checkSecurity(_appState.value.settings.strict)
            }
        } catch (e: Exception) {
            return e.message ?: "Не удалось разобрать ключ."
        }
        val finalName = name.trim().ifEmpty { endpoint.title }
        val profile = Profile(name = finalName, key = trimmedKey)
        return try {
            val (nextState, added) = _appState.value.merge(listOf(profile))
            _appState.value = nextState.normalizedSelection()
            persistState(nextState.normalizedSelection())
            VpnEngineBus.appendLog(
                if (added > 0) "Добавлен профиль «$finalName»." else "Выбран существующий профиль «$finalName».",
            )
            _transient.update { it.copy(activeDialog = ActiveDialog.None) }
            null
        } catch (e: Exception) {
            e.message ?: "Не удалось добавить профиль."
        }
    }

    override fun onUpdateProfile(index: Int, key: String, name: String): String? {
        val current = _appState.value
        val existing = current.profiles.getOrNull(index) ?: return "Профиль не найден."
        val trimmedKey = key.trim()
        val endpoint = try {
            ProfileParser.parse(trimmedKey).also {
                it.checkSecurity(current.settings.strict)
            }
        } catch (e: Exception) {
            return e.message ?: "Не удалось разобрать ключ."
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

    override fun onPasteFromClipboard(): String? = clipboardReader()

    override fun onImportSubscription(url: String) {
        if (_transient.value.loadingSubscription) return
        _transient.update { it.copy(loadingSubscription = true) }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching { SubscriptionClient.fetch(url) }
            }
            result.onSuccess { incoming ->
                try {
                    val strict = _appState.value.settings.strict
                    for (p in incoming) {
                        ProfileParser.parse(p.key).checkSecurity(strict)
                    }
                    val (nextState, added) = _appState.value.merge(incoming)
                    _appState.value = nextState.normalizedSelection()
                    persistState(nextState.normalizedSelection())
                    VpnEngineBus.appendLog("Подписка загружена: +$added профилей.")
                    _transient.update {
                        it.copy(
                            loadingSubscription = false,
                            activeDialog = ActiveDialog.None,
                            bannerNotice = "Добавлено из подписки: $added",
                        )
                    }
                } catch (e: Exception) {
                    _transient.update {
                        it.copy(
                            loadingSubscription = false,
                            errorDialog = e.message ?: "Профили из подписки не прошли проверку.",
                        )
                    }
                }
            }.onFailure { err ->
                _transient.update {
                    it.copy(
                        loadingSubscription = false,
                        errorDialog = err.message ?: "Не удалось загрузить подписку.",
                    )
                }
            }
        }
    }

    override fun onOpenFileImport() {
        _effects.trySend(UiEffect.OpenFileImport)
    }

    override fun onOpenQrImageImport() {
        _effects.trySend(UiEffect.OpenQrImageImport)
    }

    override fun onExportSettings() {
        try {
            val json = BundleCodec.exportSettings(_appState.value.settings)
            _effects.trySend(UiEffect.ExportJson("vip-vpn-settings.json", json))
        } catch (e: Exception) {
            _transient.update { it.copy(errorDialog = e.message ?: "Ошибка экспорта настроек.") }
        }
    }

    override fun onExportFullBundle() {
        try {
            val state = _appState.value
            val json = BundleCodec.exportBundle(state.settings, state.profiles)
            _effects.trySend(UiEffect.ExportJson("vip-vpn-bundle.json", json))
        } catch (e: Exception) {
            _transient.update { it.copy(errorDialog = e.message ?: "Ошибка экспорта конфигурации.") }
        }
    }

    override fun onSaveSettings(settings: Settings): String? {
        return try {
            settings.validate()
            val profiles = _appState.value.profiles
            val keptReserve = settings.reserve?.takeIf { res ->
                profiles.any { p -> p.identity().map { it.toInt() and 0xFF } == res }
            }
            val normalized = settings.copy(reserve = keptReserve)
            updateAppState(onSaved = { notifyServiceReloadAutoPause() }) { it.copy(settings = normalized) }
            VpnEngineBus.appendLog("Настройки сохранены.")
            _transient.update { it.copy(bannerNotice = "Настройки сохранены.") }
            null
        } catch (e: Exception) {
            e.message ?: "Неверные настройки."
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
        updateAppState(onSaved = { notifyServiceReloadAutoPause() }) { current ->
            current.copy(settings = current.settings.copy(autoPausePackages = normalized))
        }
        VpnEngineBus.appendLog("Автопауза: сохранено приложений — ${normalized.size}.")
        _transient.update {
            it.copy(
                activeDialog = ActiveDialog.Settings,
                bannerNotice = "Приложений для автопаузы: ${normalized.size}",
            )
        }
    }

    override fun onLoadInstalledApps() {
        viewModelScope.launch {
            val apps = withContext(Dispatchers.IO) {
                val pm = app.packageManager
                val selfPkg = app.packageName
                runCatching {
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
            _transient.update { it.copy(installedApps = apps) }
        }
    }

    override fun onCopyLogs() {
        val text = VpnEngineBus.logs.value.joinToString("\n")
        _effects.trySend(UiEffect.CopyText("VIP VPN Logs", text))
        _transient.update { it.copy(bannerNotice = "Журнал скопирован.") }
    }

    override fun onClearLogs() {
        VpnEngineBus.clearLogs()
    }

    override fun onOpenDialog(dialog: ActiveDialog) {
        _transient.update { it.copy(activeDialog = dialog) }
    }

    override fun onDismissDialog() {
        _transient.update { it.copy(activeDialog = ActiveDialog.None) }
    }

    override fun onDismissError() {
        _transient.update { it.copy(errorDialog = null) }
    }

    override fun onDismissNotice() {
        _transient.update { it.copy(bannerNotice = null) }
    }

    override fun onShareOrOpenLink(url: String) {
        _effects.trySend(UiEffect.OpenUrl(url))
    }

    private fun currentUpdateProxyPort(): Int? =
        if (VpnEngineBus.status.value is VpnStatus.Connected) {
            _appState.value.settings.port
        } else {
            null
        }

    override fun onCheckUpdate(silent: Boolean) {
        val current = _transient.value.updateState
        if (current is UpdateUiState.Checking || current is UpdateUiState.Downloading) return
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
        val proxyPort = currentUpdateProxyPort()
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    UpdateManager.check(
                        currentVersion = BuildConfig.VERSION_NAME,
                        proxyPort = proxyPort,
                    )
                }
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
                val msg = err.message ?: "Не удалось проверить обновления."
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
        updateDownloadCancelled.set(false)
        _transient.update {
            it.copy(
                updateState = UpdateUiState.Downloading(release, 0L, release.sizeBytes),
                activeDialog = ActiveDialog.Update,
            )
        }
        val proxyPort = currentUpdateProxyPort()
        updateDownloadJob = viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                var lastEmitMs = 0L
                runCatching {
                    UpdateManager.downloadVerified(
                        release = release,
                        cacheDir = app.cacheDir,
                        currentVersion = BuildConfig.VERSION_NAME,
                        proxyPort = proxyPort,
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
                        isCancelled = { updateDownloadCancelled.get() },
                    )
                }
            }
            result.onSuccess { apkFile ->
                VpnEngineBus.appendLog("Обновление ${release.version} скачано и проверено по SHA-256.")
                _transient.update {
                    it.copy(
                        updateState = UpdateUiState.ReadyToInstall(release, apkFile.absolutePath),
                        activeDialog = ActiveDialog.Update,
                    )
                }
                _effects.trySend(UiEffect.InstallApk(apkFile.absolutePath))
            }.onFailure { err ->
                if (updateDownloadCancelled.get()) {
                    _transient.update { it.copy(updateState = UpdateUiState.Available(release)) }
                } else {
                    val msg = err.message ?: "Не удалось загрузить обновление."
                    VpnEngineBus.appendLog("Ошибка загрузки обновления: $msg")
                    _transient.update { it.copy(updateState = UpdateUiState.Error(msg)) }
                }
            }
        }
    }

    override fun onCancelUpdateDownload() {
        updateDownloadCancelled.set(true)
        updateDownloadJob?.cancel()
        updateDownloadJob = null
    }

    override fun onInstallDownloadedUpdate() {
        val st = _transient.value.updateState as? UpdateUiState.ReadyToInstall ?: return
        _effects.trySend(UiEffect.InstallApk(st.apkPath))
    }

    private fun shredAndDelete(file: File) {
        try {
            val len = file.length()
            if (len in 1..(MAX_IMPORT_BYTES.toLong())) {
                val zeros = ByteArray(len.toInt().coerceAtMost(4096))
                SecureRandom().nextBytes(zeros)
                FileOutputStream(file).use { out ->
                    var remaining = len
                    while (remaining > 0) {
                        val chunk = remaining.coerceAtMost(zeros.size.toLong()).toInt()
                        out.write(zeros, 0, chunk)
                        remaining -= chunk
                    }
                    out.flush()
                    out.fd.sync()
                }
                Arrays.fill(zeros, 0.toByte())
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
