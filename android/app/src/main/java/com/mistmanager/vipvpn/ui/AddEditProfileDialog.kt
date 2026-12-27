package com.mistmanager.vipvpn.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mistmanager.vipvpn.core.ManualProfileForm
import com.mistmanager.vipvpn.core.PROTOCOL_TYPES

private val SECURITY_OPTIONS = listOf("TLS", "REALITY", "Без TLS")
private val TRANSPORT_OPTIONS = listOf("TCP", "WebSocket", "gRPC", "HTTPUpgrade")

@Composable
fun AddEditProfileDialog(
    state: UiState,
    actions: UiActions,
    editIndex: Int?,
    initialTab: AddTab,
    prefillText: String,
) {
    val isEdit = editIndex != null
    val editingProfile = editIndex?.let { state.profiles.getOrNull(it) }

    var activeTab by remember(editIndex, initialTab) {
        mutableStateOf(if (isEdit) AddTab.Paste else initialTab)
    }
    var name by remember(editIndex) { mutableStateOf(editingProfile?.name.orEmpty()) }
    var keyInput by remember(editIndex, prefillText) { mutableStateOf(prefillText) }
    var revealCurrentKey by remember { mutableStateOf(false) }

    // Subscription tab
    var subUrl by remember(prefillText) {
        mutableStateOf(if (initialTab == AddTab.Subscription) prefillText else "")
    }
    var revealSub by remember { mutableStateOf(false) }

    // Manual tab state matching src/ui/layout.rs
    var protoKind by remember { mutableIntStateOf(0) }
    var host by remember { mutableStateOf("") }
    var port by remember { mutableStateOf("443") }
    var user by remember { mutableStateOf("") }
    var pass by remember { mutableStateOf("") }
    var revealPass by remember { mutableStateOf(false) }
    var security by remember { mutableIntStateOf(0) }
    var sni by remember { mutableStateOf("") }
    var publicKey by remember { mutableStateOf("") }
    var shortId by remember { mutableStateOf("") }
    var transport by remember { mutableIntStateOf(0) }
    var path by remember { mutableStateOf("") }
    var header by remember { mutableStateOf("") }
    var vision by remember { mutableStateOf(false) }

    var localError by remember { mutableStateOf<String?>(null) }

    val title = when {
        isEdit -> "Изменение профиля"
        activeTab == AddTab.Manual -> "Свой сервер"
        activeTab == AddTab.Subscription -> "Импорт подписки"
        else -> "Добавление по ключу"
    }
    val titleIcon = when {
        isEdit -> RetroArt.PEN
        activeTab == AddTab.Manual -> RetroArt.PC
        activeTab == AddTab.Subscription -> RetroArt.GLOBE
        else -> RetroArt.KEY
    }

    RetroWindowDialog(
        title = title,
        icon = titleIcon,
        onDismiss = actions::onDismissDialog,
    ) {
        if (!isEdit) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(3.dp),
            ) {
                AddTab.entries.forEach { tab ->
                    RetroTabButton(
                        label = tab.label,
                        selected = activeTab == tab,
                        onClick = {
                            localError = null
                            activeTab = tab
                        },
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f, fill = false)
                .verticalScroll(rememberScrollState()),
        ) {
            when {
                isEdit || activeTab == AddTab.Paste -> {
                    RetroGroupBox(title = "Профиль") {
                        BasicText(
                            text = "Имя (необязательно)",
                            style = qipTextStyle(size = 12.sp, color = QipColors.Ink),
                        )
                        Spacer(Modifier.height(3.dp))
                        RetroTextField(
                            value = name,
                            onValueChange = { name = it },
                            placeholder = "Например, Основной сервер",
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Spacer(Modifier.height(8.dp))
                        BasicText(
                            text = if (isEdit) {
                                "Новый ключ. Оставьте поле пустым, чтобы сохранить текущий ключ."
                            } else {
                                "Вставьте ключ, список ссылок по одной в строке или конфигурацию WireGuard."
                            },
                            style = qipTextStyle(size = 12.sp, color = QipColors.Ink),
                        )
                        Spacer(Modifier.height(4.dp))
                        RetroTextField(
                            value = keyInput,
                            onValueChange = {
                                keyInput = it
                                localError = null
                            },
                            singleLine = false,
                            minLines = 4,
                            maxLines = 6,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            placeholder = "vless://… / hy2://… / ss://… / vmess://…",
                            modifier = Modifier.fillMaxWidth().height(98.dp),
                        )
                        Spacer(Modifier.height(8.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(5.dp),
                        ) {
                            RetroButton(
                                text = "Вставить",
                                icon = RetroArt.KEY,
                                fontSize = 11.sp,
                                contentPadding = PaddingValues(horizontal = 6.dp, vertical = 4.dp),
                                onClick = {
                                    val clip = actions.onPasteFromClipboard()
                                    if (!clip.isNullOrBlank()) {
                                        keyInput = clip
                                        localError = null
                                    } else {
                                        localError = "Буфер обмена пуст."
                                    }
                                },
                                modifier = Modifier.weight(1f),
                            )
                            RetroButton(
                                text = "Файл",
                                icon = RetroArt.FOLDER,
                                enabled = !state.isBusy,
                                fontSize = 11.sp,
                                contentPadding = PaddingValues(horizontal = 6.dp, vertical = 4.dp),
                                onClick = actions::onOpenFileImport,
                                modifier = Modifier.weight(0.85f),
                            )
                            if (isEdit && editingProfile != null) {
                                RetroButton(
                                    text = if (revealCurrentKey) "Скрыть" else "Показать",
                                    icon = RetroArt.SEARCH,
                                    fontSize = 11.sp,
                                    contentPadding = PaddingValues(horizontal = 6.dp, vertical = 4.dp),
                                    onClick = {
                                        revealCurrentKey = !revealCurrentKey
                                        keyInput = if (revealCurrentKey) editingProfile.key else ""
                                    },
                                    modifier = Modifier.weight(1.05f),
                                )
                            }
                        }
                        if (!isEdit) {
                            Spacer(Modifier.height(6.dp))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(5.dp),
                            ) {
                                RetroButton(
                                    text = "QR-камера",
                                    icon = RetroArt.SEARCH,
                                    fontSize = 11.sp,
                                    onClick = { actions.onOpenDialog(ActiveDialog.QrScanner) },
                                    modifier = Modifier.weight(1f),
                                )
                                RetroButton(
                                    text = "QR из галереи",
                                    icon = RetroArt.FOLDER,
                                    fontSize = 11.sp,
                                    onClick = actions::onOpenQrImageImport,
                                    modifier = Modifier.weight(1f),
                                )
                            }
                        }
                    }
                }

                activeTab == AddTab.Subscription -> {
                    RetroGroupBox(title = "Ссылка на подписку") {
                        BasicText(
                            text = "Введите адрес HTTPS со списком ключей",
                            style = qipTextStyle(size = 12.sp, color = QipColors.Ink),
                        )
                        Spacer(Modifier.height(6.dp))
                        RetroTextField(
                            value = subUrl,
                            onValueChange = {
                                subUrl = it
                                localError = null
                            },
                            singleLine = true,
                            placeholder = "https://example.org/sub",
                            visualTransformation = if (revealSub) {
                                VisualTransformation.None
                            } else {
                                PasswordVisualTransformation()
                            },
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Spacer(Modifier.height(8.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            RetroButton(
                                text = "Вставить из буфера",
                                icon = RetroArt.KEY,
                                fontSize = 11.sp,
                                onClick = {
                                    val clip = actions.onPasteFromClipboard()
                                    if (!clip.isNullOrBlank()) {
                                        subUrl = clip.trim()
                                        localError = null
                                    } else {
                                        localError = "Буфер обмена пуст."
                                    }
                                },
                            )
                            RetroCheckbox(
                                checked = revealSub,
                                onCheckedChange = { revealSub = it },
                                label = "Показать",
                            )
                        }
                        RetroHorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))
                        Row(verticalAlignment = Alignment.Top) {
                            RetroSprite(
                                bitmap = if (state.loadingSubscription) RetroArt.CLOCK else RetroArt.INFO,
                                size = 16.dp,
                                contentDescription = null,
                            )
                            Spacer(Modifier.width(8.dp))
                            BasicText(
                                text = if (state.loadingSubscription) {
                                    "Загрузка подписки…"
                                } else {
                                    "Клиент загрузит ключи в формате UTF-8 или Base64. Чтобы обновить список, вставьте адрес повторно."
                                },
                                style = qipTextStyle(size = 12.sp, color = QipColors.Blue),
                                modifier = Modifier.weight(1f),
                            )
                        }
                    }
                }

                activeTab == AddTab.Manual -> {
                    val isVless = protoKind == 0
                    val isVmess = protoKind == 8
                    val isSs = protoKind == 3
                    val userEnabled = protoKind !in setOf(1, 2)
                    val passEnabled = !isVless && !isVmess
                    val secEnabled = isVless || isVmess
                    val reality = secEnabled && security == 1
                    val sniEnabled = if (secEnabled) security != 2 else protoKind in setOf(1, 2, 6, 7)
                    val trEnabled = isVless || isVmess || protoKind == 2
                    val pathEnabled = trEnabled && transport > 0
                    val headerEnabled = trEnabled && (transport == 1 || transport == 3)
                    val flowEnabled = isVless && transport == 0 && security != 2

                    RetroGroupBox(title = "Параметры сервера") {
                        LabeledField("Имя профиля") {
                            RetroTextField(
                                value = name,
                                onValueChange = { name = it },
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                        Spacer(Modifier.height(6.dp))
                        LabeledField("Протокол") {
                            RetroDropdown(
                                items = PROTOCOL_TYPES,
                                selectedIndex = protoKind,
                                onSelect = { next ->
                                    protoKind = next
                                    if (port in setOf("443", "1080", "8080", "8388", "")) {
                                        port = when (next) {
                                            3 -> "8388"
                                            4 -> "1080"
                                            5 -> "8080"
                                            else -> "443"
                                        }
                                    }
                                    if (next == 3) {
                                        user = "aes-256-gcm"
                                    } else if (user == "aes-256-gcm") {
                                        user = ""
                                    }
                                    if (next != 0 && next != 8) {
                                        security = if (next in 3..5) 2 else 0
                                    }
                                    if (next !in setOf(0, 2, 8)) {
                                        transport = 0
                                    }
                                },
                                labelOf = { it },
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                        Spacer(Modifier.height(6.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Column(modifier = Modifier.weight(1.7f)) {
                                LabeledField("Адрес / IP") {
                                    RetroTextField(
                                        value = host,
                                        onValueChange = { host = it },
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                }
                            }
                            Column(modifier = Modifier.weight(0.75f)) {
                                LabeledField("Порт") {
                                    RetroTextField(
                                        value = port,
                                        onValueChange = { port = it },
                                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                }
                            }
                        }
                        Spacer(Modifier.height(6.dp))
                        val userLabel = when (protoKind) {
                            0, 7, 8 -> "UUID"
                            3 -> "Метод"
                            else -> "Логин"
                        }
                        LabeledField(userLabel) {
                            RetroTextField(
                                value = user,
                                onValueChange = { user = it },
                                enabled = userEnabled,
                                fontFamily = if (protoKind in setOf(0, 7, 8)) FontFamily.Monospace else FontFamily.SansSerif,
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                        Spacer(Modifier.height(6.dp))
                        LabeledField("Пароль") {
                            RetroTextField(
                                value = pass,
                                onValueChange = { pass = it },
                                enabled = passEnabled,
                                visualTransformation = if (revealPass) {
                                    VisualTransformation.None
                                } else {
                                    PasswordVisualTransformation()
                                },
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                        if (passEnabled || isSs) {
                            RetroCheckbox(
                                checked = revealPass,
                                onCheckedChange = { revealPass = it },
                                label = "Показать пароль",
                                enabled = passEnabled,
                            )
                        }
                    }

                    Spacer(Modifier.height(6.dp))

                    RetroGroupBox(title = "Параметры соединения") {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                LabeledField("Защита") {
                                    RetroDropdown(
                                        items = SECURITY_OPTIONS,
                                        selectedIndex = security,
                                        enabled = secEnabled,
                                        onSelect = { security = it },
                                        labelOf = { it },
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                }
                            }
                            Column(modifier = Modifier.weight(1.3f)) {
                                LabeledField("SNI") {
                                    RetroTextField(
                                        value = sni,
                                        onValueChange = { sni = it },
                                        enabled = sniEnabled,
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                }
                            }
                        }
                        Spacer(Modifier.height(6.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Column(modifier = Modifier.weight(1.5f)) {
                                LabeledField("Ключ REALITY") {
                                    RetroTextField(
                                        value = publicKey,
                                        onValueChange = { publicKey = it },
                                        enabled = reality,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.sp,
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                }
                            }
                            Column(modifier = Modifier.weight(0.8f)) {
                                LabeledField("Short ID") {
                                    RetroTextField(
                                        value = shortId,
                                        onValueChange = { shortId = it },
                                        enabled = reality,
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.sp,
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                }
                            }
                        }
                        Spacer(Modifier.height(6.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                LabeledField("Транспорт") {
                                    RetroDropdown(
                                        items = TRANSPORT_OPTIONS,
                                        selectedIndex = transport,
                                        enabled = trEnabled,
                                        onSelect = { transport = it },
                                        labelOf = { it },
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                }
                            }
                            Column(modifier = Modifier.weight(1.3f)) {
                                LabeledField(if (transport == 2) "Сервис" else "Путь") {
                                    RetroTextField(
                                        value = path,
                                        onValueChange = { path = it },
                                        enabled = pathEnabled,
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                }
                            }
                        }
                        Spacer(Modifier.height(6.dp))
                        LabeledField("Host") {
                            RetroTextField(
                                value = header,
                                onValueChange = { header = it },
                                enabled = headerEnabled,
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                        RetroCheckbox(
                            checked = vision,
                            onCheckedChange = { vision = it },
                            label = "XTLS Vision",
                            enabled = flowEnabled,
                        )
                    }
                }
            }

            if (localError != null) {
                Spacer(Modifier.height(6.dp))
                BasicText(
                    text = localError.orEmpty(),
                    style = qipTextStyle(size = 12.sp, weight = FontWeight.Bold, color = QipColors.Red),
                )
            }
        }

        RetroHorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp, Alignment.End),
        ) {
            val primaryLabel = when {
                isEdit -> "Сохранить"
                activeTab == AddTab.Subscription -> "Загрузить"
                activeTab == AddTab.Manual -> "Сохранить"
                else -> "Добавить"
            }
            RetroButton(
                text = primaryLabel,
                icon = RetroArt.ON,
                isDefault = true,
                enabled = !state.loadingSubscription,
                onClick = {
                    localError = null
                    when {
                        isEdit && editIndex != null -> {
                            val err = actions.onUpdateProfile(editIndex, keyInput, name)
                            if (err != null) localError = err else actions.onDismissDialog()
                        }
                        activeTab == AddTab.Paste -> {
                            val err = actions.onAddProfileFromKey(keyInput, name)
                            if (err != null) localError = err else actions.onDismissDialog()
                        }
                        activeTab == AddTab.Subscription -> {
                            val trimmed = subUrl.trim()
                            if (trimmed.isEmpty()) {
                                localError = "Введите ссылку на подписку HTTPS."
                            } else {
                                actions.onImportSubscription(trimmed)
                            }
                        }
                        activeTab == AddTab.Manual -> {
                            try {
                                val form = ManualProfileForm(
                                    kind = protoKind,
                                    host = host,
                                    port = port,
                                    user = user,
                                    pass = pass,
                                    sni = sni,
                                    security = security,
                                    publicKey = publicKey,
                                    shortId = shortId,
                                    vision = vision,
                                    transport = transport,
                                    path = path,
                                    header = header,
                                )
                                val uri = form.toKeyUri()
                                val err = actions.onAddProfileFromKey(uri, name)
                                if (err != null) localError = err else actions.onDismissDialog()
                            } catch (e: IllegalArgumentException) {
                                localError = e.message ?: "Проверьте параметры сервера."
                            }
                        }
                    }
                },
                modifier = Modifier.width(128.dp),
            )
            RetroButton(
                text = "Отмена",
                onClick = actions::onDismissDialog,
                modifier = Modifier.width(100.dp),
            )
        }
    }
}

@Composable
private fun LabeledField(
    label: String,
    content: @Composable () -> Unit,
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        BasicText(
            text = label,
            style = qipTextStyle(size = 11.sp, color = QipColors.Sub),
        )
        Spacer(Modifier.height(2.dp))
        content()
    }
}
