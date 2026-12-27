package com.mistmanager.vipvpn.ui

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.displayCutoutPadding
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsTopHeight
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.text.BasicText
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.RectangleShape
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mistmanager.vipvpn.R
import com.mistmanager.vipvpn.core.BundleCodec
import com.mistmanager.vipvpn.core.Profile
import com.mistmanager.vipvpn.core.VpnMode

internal fun isPrefillableVpnText(raw: String): Boolean {
    val trimmed = raw.trim()
    if (trimmed.isEmpty()) return false
    if (BundleCodec.isBundleText(trimmed)) return true
    if (trimmed.startsWith("[interface]", ignoreCase = true)) return true
    val uriPrefixes = listOf(
        "vless://", "vmess://", "trojan://", "hy2://", "hysteria2://",
        "hysteria://", "tuic://", "ss://", "shadowsocks://", "socks5://",
        "socks4://", "socks4a://", "socks://", "wg://", "wireguard://",
        "anytls://",
    )
    return trimmed.lineSequence().any { line ->
        val l = line.trim().lowercase()
        uriPrefixes.any { l.startsWith(it) }
    }
}

/**
 * Top-level composable hosting the QIP/ICQ main window and all retro modal windows.
 */
@Composable
fun VipVpnApp(
    state: UiState,
    actions: UiActions,
) {
    RetroTheme {
        var settingsDraft by remember { mutableStateOf<SettingsDraftHolder?>(null) }
        LaunchedEffect(state.activeDialog) {
            when (state.activeDialog) {
                ActiveDialog.Settings, ActiveDialog.Routes, ActiveDialog.AutoPauseApps -> Unit
                else -> settingsDraft = null
            }
        }

        MainScreen(state = state, actions = actions)

        when (val dialog = state.activeDialog) {
            ActiveDialog.None -> Unit
            is ActiveDialog.AddProfile -> AddEditProfileDialog(
                state = state,
                actions = actions,
                editIndex = null,
                initialTab = dialog.initialTab,
                prefillText = dialog.prefillText,
            )
            is ActiveDialog.EditProfile -> AddEditProfileDialog(
                state = state,
                actions = actions,
                editIndex = dialog.index,
                initialTab = AddTab.Paste,
                prefillText = "",
            )
            ActiveDialog.QrScanner -> QrScannerDialog(
                actions = actions,
                onDismiss = actions::onDismissDialog,
            )
            ActiveDialog.Settings -> SettingsScreen(
                state = state,
                actions = actions,
                savedDraft = settingsDraft,
                onDraftChange = { settingsDraft = it },
            )
            ActiveDialog.AutoPauseApps -> AutoPauseAppsDialog(
                state = state,
                actions = actions,
                initialPackages = settingsDraft?.draft?.autoPausePackages ?: state.settings.autoPausePackages,
                onConfirmPackages = { sorted ->
                    settingsDraft = settingsDraft?.let { cur ->
                        cur.copy(
                            draft = cur.draft.copy(autoPausePackages = sorted),
                            autoDetectPending = false,
                        )
                    }
                },
            )
            ActiveDialog.Routes -> RoutesScreen(state = state, actions = actions)
            ActiveDialog.Log -> LogScreen(state = state, actions = actions)
            ActiveDialog.About -> AboutScreen(state = state, actions = actions)
            ActiveDialog.Update -> UpdateDialog(state = state, actions = actions)
            is ActiveDialog.ConfirmDelete -> {
                val target = state.profiles.getOrNull(dialog.index)
                if (target != null) {
                    ConfirmDeleteDialog(
                        profileName = target.name,
                        onConfirm = {
                            actions.onDeleteProfile(dialog.index)
                            actions.onDismissDialog()
                        },
                        onDismiss = actions::onDismissDialog,
                    )
                }
            }
            is ActiveDialog.ImportBundlePreview -> ImportBundlePreviewDialog(
                summary = dialog.summary,
                profilesCount = state.pendingImportProfilesCount,
                onConfirm = dialog.requestId?.let { id -> { actions.onConfirmImport(id) } },
                onDismiss = actions::onDismissDialog,
            )
        }

        val err = state.errorDialog
        if (err != null) {
            if (state.storageLoadFailed) {
                RetroStorageErrorDialog(
                    message = err,
                    onRetry = actions::onRetryLoadStorage,
                    onReset = actions::onResetStorage,
                    onDismiss = actions::onDismissError,
                )
            } else {
                RetroMessageDialog(
                    title = "Ошибка",
                    message = err,
                    isError = true,
                    onDismiss = actions::onDismissError,
                )
            }
        }
    }
}

@Composable
fun MainScreen(
    state: UiState,
    actions: UiActions,
) {
    val gifClockMs = rememberGifClockMs(paused = state.activeDialog != ActiveDialog.None)
    val hasProfiles = state.profiles.isNotEmpty()
    val isConnected = state.status is VpnStatus.Connected
    val isConnecting = state.status is VpnStatus.Connecting
    val isPaused = state.status is VpnStatus.Paused
    val isDegraded = state.status is VpnStatus.Degraded
    val isBusy = state.isBusy

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(QipColors.Face),
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .background(QipColors.TitleStart)
                .windowInsetsTopHeight(WindowInsets.statusBars),
        )
        Column(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .navigationBarsPadding()
                .consumeWindowInsets(WindowInsets.statusBars)
                .displayCutoutPadding()
                .padding(2.dp)
                .background(QipColors.Face)
                .retroRaised()
                .padding(3.dp),
        ) {
        // Classic gradient title bar with fiery owner app icon
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(32.dp)
                .background(
                    Brush.horizontalGradient(
                        listOf(QipColors.TitleStart, QipColors.TitleEnd),
                    ),
                )
                .padding(horizontal = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Image(
                painter = painterResource(R.drawable.app_logo),
                contentDescription = null,
                contentScale = ContentScale.Fit,
                modifier = Modifier.size(22.dp),
            )
            Spacer(Modifier.width(7.dp))
            BasicText(
                text = "VIP VPN by mistmanager",
                style = qipTextStyle(size = 13.sp, weight = FontWeight.Bold, color = QipColors.White),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
        }

        Spacer(Modifier.height(4.dp))

        // Sunken solid black owner banner — always burning, sharp nearest-neighbor
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 4.dp)
                .retroSunken()
                .padding(2.dp)
                .background(QipColors.Black)
                .aspectRatio(318f / 90f),
            contentAlignment = Alignment.Center,
        ) {
            RetroGifImage(
                assetName = "cooltext521674226983126.gif",
                timeMs = gifClockMs,
                modifier = Modifier.fillMaxSize(),
            )
        }

        Spacer(Modifier.height(3.dp))

        // Icon-only top toolbar with vertical etched dividers
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 4.dp, vertical = 2.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            RetroIconButton(
                icon = RetroArt.KEY,
                contentDescription = "Вставить ключ",
                enabled = !isBusy,
                onClick = {
                    val clip = actions.onPasteFromClipboard().orEmpty()
                    val prefill = if (isPrefillableVpnText(clip)) clip else ""
                    actions.onOpenDialog(ActiveDialog.AddProfile(AddTab.Paste, prefill))
                },
                modifier = Modifier.weight(1f),
            )
            RetroIconButton(
                icon = RetroArt.PC,
                contentDescription = "Добавить вручную",
                enabled = !isBusy,
                onClick = { actions.onOpenDialog(ActiveDialog.AddProfile(AddTab.Manual)) },
                modifier = Modifier.weight(1f),
            )
            RetroIconButton(
                icon = RetroArt.FOLDER,
                contentDescription = "Импорт файла или конфига",
                enabled = !isBusy,
                onClick = actions::onOpenFileImport,
                modifier = Modifier.weight(1f),
            )
            RetroIconButton(
                icon = RetroArt.GLOBE,
                contentDescription = "Подписка",
                enabled = !isBusy,
                onClick = { actions.onOpenDialog(ActiveDialog.AddProfile(AddTab.Subscription)) },
                modifier = Modifier.weight(1f),
            )

            RetroVerticalDivider(
                height = 24.dp,
                modifier = Modifier.padding(horizontal = 2.dp),
            )

            RetroIconButton(
                icon = if (isBusy) RetroArt.STOP else RetroArt.ARROW,
                contentDescription = if (isBusy) "Отключить" else "Подключить",
                enabled = hasProfiles || isBusy,
                onClick = actions::onToggleConnect,
                modifier = Modifier.weight(1f),
            )
            RetroIconButton(
                icon = RetroArt.SEARCH,
                contentDescription = "Проверить соединение",
                enabled = hasProfiles && !isBusy,
                onClick = { actions.onTestProfile(state.selectedIndex) },
                modifier = Modifier.weight(1f),
            )

            RetroVerticalDivider(
                height = 24.dp,
                modifier = Modifier.padding(horizontal = 2.dp),
            )

            RetroIconButton(
                icon = RetroArt.FILE,
                contentDescription = "Журнал",
                onClick = { actions.onOpenDialog(ActiveDialog.Log) },
                modifier = Modifier.weight(1f),
            )
            RetroIconButton(
                icon = RetroArt.TOOLS,
                contentDescription = "Настройки",
                onClick = { actions.onOpenDialog(ActiveDialog.Settings) },
                modifier = Modifier.weight(1f),
            )
            RetroIconButton(
                icon = RetroArt.INFO,
                contentDescription = "О программе",
                onClick = { actions.onOpenDialog(ActiveDialog.About) },
                modifier = Modifier.weight(1f),
            )
        }

        RetroHorizontalDivider(modifier = Modifier.padding(horizontal = 4.dp, vertical = 2.dp))

        // Optional inline storage recovery strip when loadState() failed
        if (state.storageLoadFailed) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 4.dp, vertical = 2.dp)
                    .background(Color(0xFFFFECEA))
                    .retroSunken(singleLine = true)
                    .padding(horizontal = 6.dp, vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RetroSprite(RetroArt.OFF, 14.dp, contentDescription = null)
                Spacer(Modifier.width(6.dp))
                BasicText(
                    text = "Ошибка чтения хранилища.",
                    style = qipTextStyle(size = 11.sp, weight = FontWeight.Bold, color = QipColors.Red),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Spacer(Modifier.width(4.dp))
                RetroButton(
                    text = "Повторить",
                    onClick = actions::onRetryLoadStorage,
                    minHeight = 22.dp,
                    fontSize = 11.sp,
                    contentPadding = PaddingValues(horizontal = 6.dp, vertical = 0.dp),
                )
                Spacer(Modifier.width(4.dp))
                RetroButton(
                    text = "Сброс",
                    onClick = actions::onResetStorage,
                    minHeight = 22.dp,
                    fontSize = 11.sp,
                    contentPadding = PaddingValues(horizontal = 6.dp, vertical = 0.dp),
                )
            }
        }

        // Optional update-available strip
        val updBanner = state.updateState
        if (updBanner is UpdateUiState.Available || updBanner is UpdateUiState.ReadyToInstall) {
            val ver = when (updBanner) {
                is UpdateUiState.Available -> updBanner.release.version
                is UpdateUiState.ReadyToInstall -> updBanner.release.version
                else -> ""
            }
            val label = if (updBanner is UpdateUiState.ReadyToInstall) {
                "Обновление $ver готово — нажмите для установки"
            } else {
                "Доступна версия $ver — нажмите для обновления"
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 4.dp, vertical = 2.dp)
                    .background(Color(0xFFE6F4EA))
                    .retroSunken(singleLine = true)
                    .clickable { actions.onOpenDialog(ActiveDialog.Update) }
                    .padding(horizontal = 6.dp, vertical = 5.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RetroSprite(RetroArt.ON, 14.dp, contentDescription = null)
                Spacer(Modifier.width(6.dp))
                BasicText(
                    text = label,
                    style = qipTextStyle(size = 11.sp, weight = FontWeight.Bold, color = QipColors.Good),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
            }
        }

        // Optional inline notice strip (e.g., degraded warning or reserve switch)
        val notice = state.bannerNotice
        if (notice != null) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 4.dp, vertical = 2.dp)
                    .background(Color(0xFFFFF8DC))
                    .retroSunken(singleLine = true)
                    .padding(horizontal = 6.dp, vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RetroSprite(RetroArt.INFO, 14.dp, contentDescription = null)
                Spacer(Modifier.width(6.dp))
                BasicText(
                    text = notice,
                    style = qipTextStyle(size = 11.sp, color = QipColors.Ink),
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Spacer(Modifier.width(4.dp))
                RetroButton(
                    text = "×",
                    onClick = actions::onDismissNotice,
                    minHeight = 22.dp,
                    fontSize = 11.sp,
                    contentPadding = PaddingValues(horizontal = 6.dp, vertical = 0.dp),
                )
            }
        }

        // Optional auto-pause strip (fire stays strictly OFF during VpnStatus.Paused)
        val paused = state.status as? VpnStatus.Paused
        if (paused != null) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 4.dp, vertical = 2.dp)
                    .background(Color(0xFFFFF8DC))
                    .retroSunken(singleLine = true)
                    .padding(horizontal = 6.dp, vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RetroSprite(RetroArt.CLOCK, 14.dp, contentDescription = null)
                Spacer(Modifier.width(6.dp))
                BasicText(
                    text = "VPN на паузе (${paused.appLabel}). Включится сам при выходе.",
                    style = qipTextStyle(size = 11.sp, color = QipColors.Ink),
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Spacer(Modifier.width(6.dp))
                RetroButton(
                    text = "Включить",
                    icon = RetroArt.ARROW,
                    onClick = actions::onResumeFromPause,
                    minHeight = 24.dp,
                    fontSize = 11.sp,
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                )
            }
        }

        // Main sunken server list panel (#E5F2FF -> #FFFFFF)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .padding(horizontal = 4.dp, vertical = 2.dp)
                .retroPanel()
                .padding(2.dp),
        ) {
            // Panel header (#D9E4F3 -> #F4F8FC + #96A8BD bottom line)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(30.dp)
                    .background(
                        Brush.horizontalGradient(
                            listOf(QipColors.PanelHeaderStart, QipColors.PanelHeaderEnd),
                        ),
                    )
                    .padding(horizontal = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RetroSprite(RetroArt.FOLDER, 16.dp, contentDescription = null)
                Spacer(Modifier.width(7.dp))
                BasicText(
                    text = "Мои серверы (${state.profiles.size})",
                    style = qipTextStyle(size = 13.sp, weight = FontWeight.Bold, color = QipColors.Blue),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Box(
                Modifier
                    .fillMaxWidth()
                    .height(1.dp)
                    .background(QipColors.PanelHeaderRule),
            )

            // Server list / empty state + pc.gif
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
            ) {
                if (!hasProfiles) {
                    Column(
                        modifier = Modifier.fillMaxSize(),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.Center,
                    ) {
                        RetroGifImage(
                            assetName = "pc.gif",
                            timeMs = gifClockMs,
                            modifier = Modifier.size(width = 100.dp, height = 75.dp),
                        )
                        Spacer(Modifier.height(12.dp))
                        BasicText(
                            text = "Список пуст",
                            style = qipTextStyle(size = 14.sp, weight = FontWeight.Bold, color = QipColors.Blue),
                        )
                        Spacer(Modifier.height(6.dp))
                        BasicText(
                            text = "Скопируйте ключ",
                            style = qipTextStyle(size = 13.sp, color = QipColors.Sub),
                        )
                        Spacer(Modifier.height(2.dp))
                        BasicText(
                            text = "и нажмите кнопку с ключом",
                            style = qipTextStyle(size = 13.sp, color = QipColors.Ink),
                        )
                    }
                } else {
                    LazyColumn(
                        modifier = Modifier.fillMaxSize(),
                    ) {
                        itemsIndexed(
                            items = state.profiles,
                            key = { idx, p -> "${idx}_${p.name}_${p.key.hashCode()}" },
                        ) { index, profile ->
                            val isSelected = index == state.selectedIndex
                            val meta = state.profileMeta[index]
                            // CRITICAL RULE: burn.gif + torch.gif ONLY when status is VpnStatus.Connected (verified HTTPS 2xx)!
                            val isBurning = (state.status as? VpnStatus.Connected)?.profileIndex == index
                            ServerRow(
                                profile = profile,
                                meta = meta,
                                selected = isSelected,
                                burning = isBurning,
                                connecting = isConnecting && state.activeProfileIndex == index,
                                testing = state.testingIndex == index,
                                connectedPingMs = if (isBurning) (state.status as VpnStatus.Connected).pingMs else null,
                                activeIsReserve = if (isBurning) (state.status as VpnStatus.Connected).activeIsReserve else false,
                                gifClockMs = gifClockMs,
                                onClick = { actions.onSelectProfile(index) },
                                onDoubleClick = {
                                    if (!isBusy) {
                                        actions.onSelectProfile(index)
                                        actions.onToggleConnect()
                                    }
                                },
                            )
                        }
                        if (state.profiles.size <= 4) {
                            item(key = "pc_decor") {
                                Box(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(top = 24.dp, bottom = 12.dp),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    RetroGifImage(
                                        assetName = "pc.gif",
                                        timeMs = gifClockMs,
                                        modifier = Modifier.size(width = 96.dp, height = 72.dp),
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // Etched divider + two classic 88×31 banners at 2× nearest-neighbor (176×62 scaled neatly to fit)
            RetroHorizontalDivider(modifier = Modifier.padding(horizontal = 6.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 6.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RetroGifImage(
                    assetName = "privacy.gif",
                    timeMs = gifClockMs,
                    modifier = Modifier
                        .weight(1f, fill = false)
                        .width(176.dp)
                        .aspectRatio(88f / 31f),
                )
                RetroGifImage(
                    assetName = "coffee.gif",
                    timeMs = gifClockMs,
                    modifier = Modifier
                        .weight(1f, fill = false)
                        .width(176.dp)
                        .aspectRatio(88f / 31f),
                )
            }
        }

        Spacer(Modifier.height(4.dp))

        // Bottom thumb-friendly QIP rectangular button row
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 4.dp),
            horizontalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            RetroButton(
                text = if (isBusy) "Стоп" else "Старт",
                icon = if (isBusy) RetroArt.STOP else RetroArt.ARROW,
                isDefault = hasProfiles,
                enabled = hasProfiles || isBusy,
                minHeight = 40.dp,
                contentPadding = PaddingValues(horizontal = 6.dp, vertical = 4.dp),
                onClick = actions::onToggleConnect,
                modifier = Modifier.weight(1.05f),
            )
            RetroButton(
                text = "Добавить",
                icon = RetroArt.ADD,
                enabled = !isBusy,
                minHeight = 40.dp,
                contentPadding = PaddingValues(horizontal = 6.dp, vertical = 4.dp),
                onClick = {
                    val clip = actions.onPasteFromClipboard().orEmpty()
                    val prefill = if (isPrefillableVpnText(clip)) clip else ""
                    actions.onOpenDialog(ActiveDialog.AddProfile(AddTab.Paste, prefill))
                },
                modifier = Modifier.weight(1.25f),
            )
            RetroButton(
                text = "Изм.",
                icon = RetroArt.PEN,
                enabled = hasProfiles && !isBusy,
                minHeight = 40.dp,
                contentPadding = PaddingValues(horizontal = 6.dp, vertical = 4.dp),
                onClick = { actions.onOpenDialog(ActiveDialog.EditProfile(state.selectedIndex)) },
                modifier = Modifier.weight(0.85f),
            )
            RetroButton(
                text = "",
                icon = RetroArt.REMOVE,
                contentDescription = "Удалить сервер",
                enabled = hasProfiles && !isBusy,
                minHeight = 40.dp,
                contentPadding = PaddingValues(horizontal = 0.dp, vertical = 4.dp),
                onClick = { actions.onOpenDialog(ActiveDialog.ConfirmDelete(state.selectedIndex)) },
                modifier = Modifier.width(42.dp),
            )
        }

        Spacer(Modifier.height(4.dp))

        // Bottom sunken status bar with LED sprite + status text + right mode badge
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 4.dp),
            horizontalArrangement = Arrangement.spacedBy(4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Row(
                modifier = Modifier
                    .weight(1f)
                    .height(26.dp)
                    .retroSunken(singleLine = true)
                    .clickable(enabled = state.status is VpnStatus.Error) {
                        actions.onClearErrorStatus()
                    }
                    .padding(horizontal = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                val led = when {
                    isConnected -> RetroArt.ON
                    isConnecting || isPaused || state.loadingSubscription || state.testingIndex != null -> RetroArt.CLOCK
                    else -> RetroArt.OFF
                }
                RetroSprite(led, 15.dp, contentDescription = null)
                Spacer(Modifier.width(6.dp))
                val footerText = when {
                    state.loadingSubscription -> "Загрузка подписки…"
                    state.status is VpnStatus.Connecting -> state.status.message
                    state.status is VpnStatus.Paused -> "На паузе: ${state.status.appLabel}"
                    state.status is VpnStatus.Degraded -> state.status.message
                    state.status is VpnStatus.Error -> state.status.message
                    else -> state.statusText
                }
                BasicText(
                    text = footerText,
                    style = qipTextStyle(
                        size = 12.sp,
                        color = if (isDegraded || state.status is VpnStatus.Error) QipColors.Red else QipColors.Ink,
                    ),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }

            if (hasProfiles) {
                val modeLabel = when (state.settings.mode) {
                    VpnMode.Tun, VpnMode.System -> "VPN"
                    VpnMode.Local -> "Локально"
                }
                Box(
                    modifier = Modifier
                        .width(74.dp)
                        .height(26.dp)
                        .retroSunken(singleLine = true),
                    contentAlignment = Alignment.Center,
                ) {
                    BasicText(
                        text = modeLabel,
                        style = qipTextStyle(size = 11.sp, color = QipColors.Blue),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun ServerRow(
    profile: Profile,
    meta: ProfileRowInfo?,
    selected: Boolean,
    burning: Boolean,
    connecting: Boolean,
    testing: Boolean,
    connectedPingMs: Long?,
    activeIsReserve: Boolean,
    gifClockMs: () -> Long,
    onClick: () -> Unit,
    onDoubleClick: () -> Unit,
) {
    val rowHeight = 48.dp
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(rowHeight)
            .combinedClickable(
                onClick = onClick,
                onDoubleClick = onDoubleClick,
            ),
    ) {
        if (burning) {
            // Two side-by-side burn.gif halves matching src/ui/layout.rs & docs/connected.png!
            Row(modifier = Modifier.fillMaxSize().background(QipColors.Black)) {
                RetroGifImage(
                    assetName = "burn.gif",
                    timeMs = gifClockMs,
                    modifier = Modifier.weight(1f).fillMaxSize(),
                )
                RetroGifImage(
                    assetName = "burn.gif",
                    timeMs = gifClockMs,
                    modifier = Modifier.weight(1f).fillMaxSize(),
                )
            }
        } else if (selected) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(
                        Brush.horizontalGradient(
                            listOf(QipColors.SelectedStart, QipColors.SelectedEnd),
                        ),
                    )
                    .border(1.dp, QipColors.Ink, RectangleShape),
            )
        } else {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(
                        Brush.horizontalGradient(
                            listOf(QipColors.PanelTop, QipColors.PanelBottom),
                        ),
                    ),
            )
        }

        Row(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (burning) {
                RetroGifImage(
                    assetName = "torch.gif",
                    timeMs = gifClockMs,
                    modifier = Modifier
                        .padding(start = 2.dp, top = 2.dp, bottom = 2.dp)
                        .size(width = 28.dp, height = 40.dp),
                )
                Spacer(Modifier.width(4.dp))
            } else {
                Spacer(Modifier.width(4.dp))
                RetroSprite(
                    bitmap = if (connecting || testing) RetroArt.CLOCK else RetroArt.PC,
                    size = 18.dp,
                    contentDescription = null,
                )
                Spacer(Modifier.width(8.dp))
            }

            Column(modifier = Modifier.weight(1f)) {
                ShadowedText(
                    text = profile.name,
                    color = if (selected || burning) QipColors.White else QipColors.Blue,
                    fontWeight = FontWeight.Bold,
                    fontSize = 13.sp,
                    shadow = burning,
                )
                val proto = meta?.protocol.orEmpty()
                val ping = connectedPingMs ?: meta?.pingMs
                val subtitleParts = buildList {
                    if (proto.isNotEmpty()) add(proto)
                    if (ping != null) add("$ping мс")
                    if (activeIsReserve) add("Резерв (активен)")
                    else if (meta?.isReserve == true) add("Резерв")
                    if (testing) add("проверка…")
                    else if (connecting) add("подключение…")
                    if (!meta?.warning.isNullOrEmpty()) add("!")
                }
                if (subtitleParts.isNotEmpty()) {
                    ShadowedText(
                        text = subtitleParts.joinToString("  ·  "),
                        color = when {
                            burning -> QipColors.White
                            selected -> QipColors.SelectedSub
                            else -> QipColors.Sub
                        },
                        fontWeight = FontWeight.Normal,
                        fontSize = 11.sp,
                        shadow = burning,
                    )
                }
            }
        }
    }
}

@Composable
private fun ShadowedText(
    text: String,
    color: Color,
    fontWeight: FontWeight,
    fontSize: androidx.compose.ui.unit.TextUnit,
    shadow: Boolean,
) {
    Box {
        if (shadow) {
            for ((dx, dy) in listOf(-1 to 0, 1 to 0, 0 to 1, 0 to -1, 1 to 1)) {
                BasicText(
                    text = text,
                    style = qipTextStyle(size = fontSize, weight = fontWeight, color = QipColors.Black),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier
                        .offset(dx.dp, dy.dp)
                        .clearAndSetSemantics {},
                )
            }
        }
        BasicText(
            text = text,
            style = qipTextStyle(size = fontSize, weight = fontWeight, color = color),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun ConfirmDeleteDialog(
    profileName: String,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
) {
    RetroWindowDialog(
        title = "Удаление профиля",
        icon = RetroArt.REMOVE,
        onDismiss = onDismiss,
    ) {
        BasicText(
            text = "Удалить сервер «$profileName» из списка?",
            style = qipTextStyle(size = 13.sp, color = QipColors.Ink),
            modifier = Modifier.padding(vertical = 8.dp),
        )
        RetroHorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
        ) {
            RetroButton(
                text = "Удалить",
                icon = RetroArt.REMOVE,
                isDefault = true,
                onClick = onConfirm,
                modifier = Modifier.width(116.dp),
            )
            RetroButton(
                text = "Отмена",
                onClick = onDismiss,
                modifier = Modifier.width(96.dp),
            )
        }
    }
}

@Composable
private fun ImportBundlePreviewDialog(
    summary: String,
    profilesCount: Int,
    onConfirm: (() -> Unit)?,
    onDismiss: () -> Unit,
) {
    RetroWindowDialog(
        title = "Импорт конфигурации",
        icon = RetroArt.FOLDER,
        onDismiss = onDismiss,
    ) {
        BasicText(
            text = summary,
            style = qipTextStyle(size = 13.sp, color = QipColors.Ink),
            modifier = Modifier.padding(vertical = 6.dp),
        )
        if (profilesCount > 0) {
            BasicText(
                text = "Найдено профилей: $profilesCount",
                style = qipTextStyle(size = 12.sp, weight = FontWeight.Bold, color = QipColors.Blue),
                modifier = Modifier.padding(bottom = 6.dp),
            )
        }
        RetroHorizontalDivider(modifier = Modifier.padding(vertical = 6.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.End,
        ) {
            if (onConfirm != null) {
                RetroButton(
                    text = "Импорт",
                    onClick = onConfirm,
                    modifier = Modifier.width(102.dp),
                )
                Spacer(Modifier.width(6.dp))
            }
            RetroButton(
                text = if (onConfirm == null) "Закрыть" else "Отмена",
                isDefault = true,
                onClick = onDismiss,
                modifier = Modifier.width(110.dp),
            )
        }
    }
}

@Composable
fun RetroMessageDialog(
    title: String,
    message: String,
    isError: Boolean = false,
    onDismiss: () -> Unit,
) {
    RetroWindowDialog(
        title = title,
        icon = if (isError) RetroArt.OFF else RetroArt.INFO,
        onDismiss = onDismiss,
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
            verticalAlignment = Alignment.Top,
        ) {
            RetroSprite(
                bitmap = if (isError) RetroArt.OFF else RetroArt.INFO,
                size = 22.dp,
                contentDescription = null,
            )
            Spacer(Modifier.width(10.dp))
            BasicText(
                text = message,
                style = qipTextStyle(
                    size = 13.sp,
                    color = if (isError) QipColors.Red else QipColors.Ink,
                    textAlign = TextAlign.Start,
                ),
                modifier = Modifier.weight(1f),
            )
        }
        RetroHorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.End,
        ) {
            RetroButton(
                text = "ОК",
                isDefault = true,
                onClick = onDismiss,
                modifier = Modifier.width(96.dp),
            )
        }
    }
}

@Composable
private fun RetroStorageErrorDialog(
    message: String,
    onRetry: () -> Unit,
    onReset: () -> Unit,
    onDismiss: () -> Unit,
) {
    RetroWindowDialog(
        title = "Ошибка хранилища",
        icon = RetroArt.OFF,
        onDismiss = onDismiss,
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
            verticalAlignment = Alignment.Top,
        ) {
            RetroSprite(
                bitmap = RetroArt.OFF,
                size = 22.dp,
                contentDescription = null,
            )
            Spacer(Modifier.width(10.dp))
            BasicText(
                text = message,
                style = qipTextStyle(
                    size = 13.sp,
                    color = QipColors.Red,
                    textAlign = TextAlign.Start,
                ),
                modifier = Modifier.weight(1f),
            )
        }
        RetroHorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(5.dp, Alignment.End),
        ) {
            RetroButton(
                text = "Повторить",
                icon = RetroArt.ON,
                isDefault = true,
                onClick = onRetry,
                modifier = Modifier.weight(1f),
            )
            RetroButton(
                text = "Сбросить",
                icon = RetroArt.REMOVE,
                onClick = onReset,
                modifier = Modifier.weight(1f),
            )
            RetroButton(
                text = "Закрыть",
                onClick = onDismiss,
                modifier = Modifier.width(80.dp),
            )
        }
    }
}
