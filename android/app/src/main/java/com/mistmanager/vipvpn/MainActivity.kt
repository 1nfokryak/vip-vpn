package com.mistmanager.vipvpn

import android.Manifest
import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.getValue
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsControllerCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import com.mistmanager.vipvpn.core.UpdateManager
import com.mistmanager.vipvpn.engine.VipVpnService
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

class MainActivity : ComponentActivity() {
    private val viewModel: MainViewModel by viewModels()

    private var pendingStartProfileIndex: Int? = null
    private val installingApk = AtomicBoolean(false)

    private val vpnPrepareLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        val profileIdx = pendingStartProfileIndex
        pendingStartProfileIndex = null
        if (result.resultCode == Activity.RESULT_OK && profileIdx != null) {
            requestNotificationPermissionThenStart(profileIdx)
        } else if (result.resultCode != Activity.RESULT_OK) {
            viewModel.showNotice("Разрешение VPN не выдано.")
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) {
        val profileIdx = pendingStartProfileIndex
        pendingStartProfileIndex = null
        if (profileIdx != null) {
            startVpnForeground(profileIdx)
        }
    }

    private val openFileLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            importTextFromUri(uri)
        }
    }

    private val openQrImageLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            importQrFromImageUri(uri)
        }
    }

    private val createDocumentLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/json"),
    ) { uri ->
        val content = viewModel.pendingExportJson
        viewModel.pendingExportJson = null
        if (uri != null && content != null) {
            writeExportToUri(uri, content)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        if (savedInstanceState != null && savedInstanceState.containsKey(KEY_PENDING_START_PROFILE_INDEX)) {
            pendingStartProfileIndex = savedInstanceState.getInt(KEY_PENDING_START_PROFILE_INDEX)
        }

        WindowCompat.setDecorFitsSystemWindows(window, false)
        @Suppress("DEPRECATION")
        window.statusBarColor = Color.parseColor("#09256C")
        @Suppress("DEPRECATION")
        window.navigationBarColor = Color.parseColor("#D4D0C8")
        WindowInsetsControllerCompat(window, window.decorView).apply {
            isAppearanceLightStatusBars = false
            isAppearanceLightNavigationBars = true
        }

        observeEffects()

        setContent {
            val state by viewModel.uiState.collectAsStateWithLifecycle()
            com.mistmanager.vipvpn.ui.VipVpnApp(
                state = state,
                actions = viewModel,
            )
        }

        viewModel.checkOneShotProvisioningImport()
        if (savedInstanceState == null) handleIntent(intent)
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        pendingStartProfileIndex?.let { outState.putInt(KEY_PENDING_START_PROFILE_INDEX, it) }
    }

    override fun onResume() {
        super.onResume()
        viewModel.refreshUsageAccess()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        viewModel.checkOneShotProvisioningImport()
        handleIntent(intent)
    }

    private fun observeEffects() {
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                viewModel.effects.collect { effect ->
                    when (effect) {
                        is UiEffect.RequestStartVpn -> beginStartVpnFlow(effect.profileIndex)
                        UiEffect.StopVpn -> startService(VipVpnService.stopIntent(this@MainActivity))
                        UiEffect.OpenFileImport -> openFileLauncher.launch(
                            arrayOf("application/json", "text/plain", "*/*"),
                        )
                        UiEffect.OpenQrImageImport -> openQrImageLauncher.launch(
                            arrayOf("image/*"),
                        )
                        is UiEffect.ExportJson -> {
                            viewModel.pendingExportJson = effect.content
                            createDocumentLauncher.launch(effect.suggestedName)
                        }
                        UiEffect.OpenAlwaysOnVpnSettings -> openAlwaysOnVpnSettings()
                        UiEffect.OpenUsageAccessSettings -> openUsageAccessSettings()
                        UiEffect.ResumeFromPause -> ContextCompat.startForegroundService(
                            this@MainActivity,
                            VipVpnService.resumeIntent(this@MainActivity),
                        )
                        is UiEffect.CopyText -> copyToClipboard(effect.label, effect.text)
                        is UiEffect.OpenUrl -> openExternalUrl(effect.url)
                        is UiEffect.InstallApk -> installApk(effect.apkPath)
                    }
                }
            }
        }
    }

    private fun beginStartVpnFlow(profileIndex: Int) {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            pendingStartProfileIndex = profileIndex
            vpnPrepareLauncher.launch(prepareIntent)
        } else {
            requestNotificationPermissionThenStart(profileIndex)
        }
    }

    private fun requestNotificationPermissionThenStart(profileIndex: Int) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                pendingStartProfileIndex = profileIndex
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                return
            }
        }
        startVpnForeground(profileIndex)
    }

    private fun startVpnForeground(profileIndex: Int) {
        ContextCompat.startForegroundService(this, VipVpnService.startIntent(this, profileIndex))
    }

    private fun handleIntent(intent: Intent?) {
        if (intent == null) return
        when (intent.action) {
            Intent.ACTION_VIEW -> {
                val uri = intent.data ?: return
                when (uri.scheme?.lowercase()) {
                    "content" -> if (
                        intent.flags and Intent.FLAG_GRANT_READ_URI_PERMISSION != 0 &&
                        !uri.authority.equals("$packageName.fileprovider", ignoreCase = true)
                    ) {
                        importTextFromUri(uri, external = true)
                    } else {
                        viewModel.showError("Откройте файл через кнопку импорта в VIP VPN.")
                    }
                    "file" -> viewModel.showError("Откройте файл через кнопку импорта в VIP VPN.")
                    else -> viewModel.handleIncomingSharedOrDeepLink(uri.toString())
                }
            }
            Intent.ACTION_SEND -> {
                val shared = intent.getStringExtra(Intent.EXTRA_TEXT)
                if (!shared.isNullOrBlank()) {
                    viewModel.handleIncomingSharedOrDeepLink(shared)
                }
            }
        }
    }

    private fun importTextFromUri(uri: Uri, external: Boolean = false) {
        lifecycleScope.launch {
            val text = withContext(Dispatchers.IO) {
                runCatching {
                    contentResolver.openInputStream(uri)?.use { input ->
                        val out = ByteArrayOutputStream()
                        val buf = ByteArray(8192)
                        var total = 0
                        while (true) {
                            val read = input.read(buf)
                            if (read == -1) break
                            total += read
                            if (total > MAX_IMPORT_BYTES) {
                                throw IllegalArgumentException("Файл слишком большой (макс. 1 МБ).")
                            }
                            out.write(buf, 0, read)
                        }
                        String(out.toByteArray(), Charsets.UTF_8)
                    }
                }
            }
            text.onSuccess { content ->
                if (content != null) {
                    if (external) viewModel.handleIncomingSharedOrDeepLink(content)
                    else viewModel.handleImportedText(content, sourceLabel = "файл")
                } else {
                    viewModel.showError("Не удалось открыть файл.")
                }
            }.onFailure { err ->
                viewModel.showError(if (external) "Ошибка чтения файла." else err.message ?: "Ошибка чтения файла.")
            }
        }
    }

    private fun importQrFromImageUri(uri: Uri) {
        lifecycleScope.launch {
            val decoded = withContext(Dispatchers.IO) {
                runCatching { decodeQrFromUri(uri) }
            }
            decoded.onSuccess { text ->
                if (!text.isNullOrBlank()) {
                    viewModel.handleIncomingSharedOrDeepLink(text)
                } else {
                    viewModel.showError("QR-код на изображении не найден.")
                }
            }.onFailure {
                viewModel.showError("Не удалось распознать QR-код на изображении.")
            }
        }
    }

    private fun decodeQrFromUri(uri: Uri): String? {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, bounds) }
        var sample = 1
        while (bounds.outWidth / sample > 1600 || bounds.outHeight / sample > 1600) {
            sample *= 2
        }
        val opts = BitmapFactory.Options().apply {
            inSampleSize = sample
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        val bitmap = contentResolver.openInputStream(uri)?.use {
            BitmapFactory.decodeStream(it, null, opts)
        } ?: return null

        return try {
            val width = bitmap.width
            val height = bitmap.height
            val pixels = IntArray(width * height)
            bitmap.getPixels(pixels, 0, width, 0, 0, width, height)
            val source = RGBLuminanceSource(width, height, pixels)
            val hints = mapOf(
                DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
                DecodeHintType.TRY_HARDER to true,
            )
            val reader = MultiFormatReader().apply { setHints(hints) }
            try {
                reader.decode(BinaryBitmap(HybridBinarizer(source))).text
            } catch (_: Exception) {
                reader.reset()
                reader.decode(BinaryBitmap(GlobalHistogramBinarizer(source))).text
            }
        } finally {
            bitmap.recycle()
        }
    }

    private fun writeExportToUri(uri: Uri, content: String) {
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(content.toByteArray(Charsets.UTF_8))
                        out.flush()
                    } ?: throw IllegalStateException("Не удалось открыть файл для записи.")
                }
            }
            result.onSuccess {
                viewModel.showNotice("Конфигурация сохранена.")
            }.onFailure { err ->
                viewModel.showError(err.message ?: "Ошибка записи файла.")
            }
        }
    }

    private fun openAlwaysOnVpnSettings() {
        val intent = Intent(Settings.ACTION_VPN_SETTINGS).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK
        }
        runCatching { startActivity(intent) }.onFailure {
            viewModel.showError("Не удалось открыть системные настройки VPN.")
        }
    }

    private fun openUsageAccessSettings() {
        val perAppIntent = Intent(
            Settings.ACTION_USAGE_ACCESS_SETTINGS,
            Uri.parse("package:$packageName"),
        ).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK
        }
        try {
            startActivity(perAppIntent)
        } catch (_: ActivityNotFoundException) {
            val fallbackIntent = Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK
            }
            runCatching { startActivity(fallbackIntent) }.onFailure {
                viewModel.showError("Не удалось открыть доступ к статистике использования.")
            }
        } catch (_: Exception) {
            viewModel.showError("Не удалось открыть доступ к статистике использования.")
        }
    }

    private fun copyToClipboard(label: String, text: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        cm.setPrimaryClip(ClipData.newPlainText(label, text))
    }

    private fun openExternalUrl(url: String) {
        runCatching {
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url))
            startActivity(intent)
        }.onFailure {
            viewModel.showError("Не удалось открыть ссылку.")
        }
    }

    private fun installApk(apkPath: String) {
        val apkFile = File(apkPath)
        if (!apkFile.isFile) {
            viewModel.onDownloadedApkMissing()
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !packageManager.canRequestPackageInstalls()) {
            val permIntent = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:$packageName"),
            ).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK
            }
            runCatching {
                startActivity(permIntent)
                viewModel.showNotice("Разрешите установку обновлений и нажмите «Установить» ещё раз.")
            }.onFailure {
                viewModel.showError("Не удалось открыть разрешение на установку APK.")
            }
            return
        }
        if (!installingApk.compareAndSet(false, true)) return
        lifecycleScope.launch {
            try {
                val verifiedFile = withContext(Dispatchers.IO) {
                    try {
                        Result.success(UpdateManager.verifyApkSignatureAndMeta(this@MainActivity, apkFile))
                    } catch (e: CancellationException) {
                        throw e
                    } catch (err: Exception) {
                        runCatching { apkFile.delete() }
                        Result.failure(err)
                    }
                }.getOrElse { err ->
                    viewModel.onDownloadedApkMissing()
                    viewModel.showError(err.message ?: "Проверка подписи обновления не пройдена.")
                    return@launch
                }
                runCatching {
                    val contentUri = FileProvider.getUriForFile(
                        this@MainActivity,
                        "${BuildConfig.APPLICATION_ID}.fileprovider",
                        verifiedFile,
                    )
                    val intent = Intent(Intent.ACTION_VIEW).apply {
                        setDataAndType(contentUri, "application/vnd.android.package-archive")
                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
                    }
                    startActivity(intent)
                }.onFailure { err ->
                    viewModel.showError(err.message ?: "Не удалось запустить установщик Android.")
                }
            } finally {
                installingApk.set(false)
            }
        }
    }

    companion object {
        private const val MAX_IMPORT_BYTES = 1024 * 1024
        private const val KEY_PENDING_START_PROFILE_INDEX = "pending_start_profile_index"
    }
}
