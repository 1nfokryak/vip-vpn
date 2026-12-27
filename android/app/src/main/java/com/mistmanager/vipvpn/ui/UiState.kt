package com.mistmanager.vipvpn.ui

import androidx.compose.runtime.Immutable
import com.mistmanager.vipvpn.core.LogRedactor
import com.mistmanager.vipvpn.core.Profile
import com.mistmanager.vipvpn.core.Settings
import com.mistmanager.vipvpn.core.UpdateManager

sealed interface VpnStatus {
    data object Disconnected : VpnStatus
    data class Connecting(val message: String = "Подключение…") : VpnStatus
    data class Connected(
        val pingMs: Long,
        val localPort: Int,
        val profileIndex: Int,
        val activeIsReserve: Boolean = false,
        val activeNote: String? = null,
        val appProxyPort: Int = 0,
        val profileIdentity: String = "",
        val appProxyToken: String = "",
    ) : VpnStatus
    data class Degraded(
        val message: String,
        val appProxyPort: Int = 0,
        val appProxyToken: String = "",
    ) : VpnStatus
    data class Paused(val appPackage: String, val appLabel: String) : VpnStatus
    data class Error(val message: String) : VpnStatus
}

internal fun VpnStatus.requestProxyAuth(): Pair<Int, String>? = when (this) {
    is VpnStatus.Connected ->
        appProxyPort.takeIf { it in 1..65535 }?.let { it to appProxyToken }
    is VpnStatus.Degraded ->
        appProxyPort.takeIf { it in 1..65535 }?.let { it to appProxyToken }
    VpnStatus.Disconnected,
    is VpnStatus.Connecting,
    is VpnStatus.Paused,
    is VpnStatus.Error,
    -> null
}

// Служебные запросы работают через тот же прокси, что и текущий сеанс.
// Явное отключение позволяет загрузить первый профиль из подписки.
internal fun VpnStatus.requestProxyPort(): Int? = when (this) {
    VpnStatus.Disconnected -> null
    is VpnStatus.Connected ->
        appProxyPort.takeIf { it in 1..65535 }
            ?: localPort.takeIf { it in 1..65535 }
            ?: throw IllegalStateException("Недоступен порт VPN.")
    is VpnStatus.Connecting,
    is VpnStatus.Paused,
    is VpnStatus.Degraded,
    is VpnStatus.Error,
    -> throw IllegalStateException("Дождитесь подключения VPN и повторите загрузку.")
}

enum class AddTab(val label: String) {
    Paste("Ключ"),
    Manual("Вручную"),
    Subscription("Подписка"),
}

sealed interface ActiveDialog {
    data object None : ActiveDialog
    data class AddProfile(
        val initialTab: AddTab = AddTab.Paste,
        val prefillText: String = "",
    ) : ActiveDialog
    data class EditProfile(val index: Int) : ActiveDialog
    data object QrScanner : ActiveDialog
    data object Settings : ActiveDialog
    data object AutoPauseApps : ActiveDialog
    data object Routes : ActiveDialog
    data object Log : ActiveDialog
    data object About : ActiveDialog
    data object Update : ActiveDialog
    data class ConfirmDelete(val index: Int) : ActiveDialog
    data class ImportBundlePreview(val summary: String, val requestId: Long? = null) : ActiveDialog
}

sealed interface UpdateUiState {
    data object Idle : UpdateUiState
    data object Checking : UpdateUiState
    data class UpToDate(val latestVersion: String) : UpdateUiState
    data class Available(val release: UpdateManager.UpdateRelease) : UpdateUiState
    data class Downloading(
        val release: UpdateManager.UpdateRelease,
        val downloadedBytes: Long,
        val totalBytes: Long,
    ) : UpdateUiState
    data class ReadyToInstall(
        val release: UpdateManager.UpdateRelease,
        val apkPath: String,
    ) : UpdateUiState
    class Error(message: String) : UpdateUiState {
        val message: String = LogRedactor.redact(message)
        override fun equals(other: Any?): Boolean = other is Error && other.message == message
        override fun hashCode(): Int = message.hashCode()
        override fun toString(): String = "Error(message=$message)"
    }
}

@Immutable
data class InstalledAppInfo(
    val packageName: String,
    val label: String,
    val isSystem: Boolean,
)

@Immutable
data class ProfileRowInfo(
    val protocol: String,
    val pingMs: Long? = null,
    val warning: String? = null,
    val isReserve: Boolean = false,
)

@Immutable
data class UiState(
    val profiles: List<Profile> = emptyList(),
    val profileMeta: Map<Int, ProfileRowInfo> = emptyMap(),
    val selectedIndex: Int = 0,
    val activeProfileIndex: Int? = null,
    val status: VpnStatus = VpnStatus.Disconnected,
    val statusText: String = "Отключено",
    val settings: Settings = Settings(),
    val logs: List<String> = emptyList(),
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
) {
    val isConnected: Boolean get() = status is VpnStatus.Connected
    val isConnecting: Boolean get() = status is VpnStatus.Connecting
    val isBusy: Boolean get() = status is VpnStatus.Connecting || status is VpnStatus.Connected || status is VpnStatus.Degraded || status is VpnStatus.Paused || testingIndex != null
}

interface UiActions {
    fun onSelectProfile(index: Int)
    fun onToggleConnect()
    fun onTestProfile(index: Int)
    fun onDeleteProfile(index: Int)
    fun onMoveProfile(index: Int, delta: Int)
    fun onAddProfileFromKey(key: String, name: String): String?
    fun onUpdateProfile(index: Int, key: String, name: String): String?
    fun onPasteFromClipboard(): String?
    fun onImportSubscription(url: String)
    fun onOpenFileImport()
    fun onConfirmImport(requestId: Long)
    fun onHandleIncomingImport(rawText: String)
    fun onOpenQrImageImport()
    fun onExportSettings()
    fun onExportFullBundle()
    fun onSaveSettings(settings: Settings): String?
    fun onOpenAlwaysOnVpnSettings()
    fun onOpenUsageAccessSettings()
    fun onResumeFromPause()
    fun onSaveAutoPausePackages(packages: List<String>)
    fun onLoadInstalledApps()
    fun onCopyLogs()
    fun onClearLogs()
    fun onOpenDialog(dialog: ActiveDialog)
    fun onDismissDialog()
    fun onDismissError()
    fun onDismissNotice()
    fun onClearErrorStatus()
    fun onRetryLoadStorage()
    fun onResetStorage()
    fun onShareOrOpenLink(url: String)
    fun onCheckUpdate(silent: Boolean = false)
    fun onStartUpdateDownload()
    fun onCancelUpdateDownload()
    fun onInstallDownloadedUpdate()
}
