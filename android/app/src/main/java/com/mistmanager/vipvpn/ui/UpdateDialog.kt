package com.mistmanager.vipvpn.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.BasicText
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mistmanager.vipvpn.BuildConfig

@Composable
fun UpdateDialog(
    state: UiState,
    actions: UiActions,
) {
    val upd = state.updateState
    RetroWindowDialog(
        title = "Обновление VIP VPN",
        icon = RetroArt.GLOBE,
        onDismiss = {
            if (upd is UpdateUiState.Downloading) {
                actions.onCancelUpdateDownload()
            }
            actions.onDismissDialog()
        },
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            BasicText(
                text = "Текущая версия: ${BuildConfig.VERSION_NAME}",
                style = qipTextStyle(size = 12.sp, color = QipColors.Sub),
            )
            Spacer(Modifier.height(8.dp))

            when (upd) {
                UpdateUiState.Idle, UpdateUiState.Checking -> {
                    BasicText(
                        text = "Проверка обновлений на GitHub…",
                        style = qipTextStyle(size = 13.sp, color = QipColors.Ink),
                    )
                }
                is UpdateUiState.UpToDate -> {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        RetroSprite(RetroArt.ON, 16.dp, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        BasicText(
                            text = "Установлена актуальная версия (${upd.latestVersion}).",
                            style = qipTextStyle(size = 13.sp, weight = FontWeight.Bold, color = QipColors.Good),
                        )
                    }
                }
                is UpdateUiState.Available -> {
                    BasicText(
                        text = "Доступна новая версия: ${upd.release.version}",
                        style = qipTextStyle(size = 14.sp, weight = FontWeight.Bold, color = QipColors.Blue),
                    )
                    Spacer(Modifier.height(4.dp))
                    val sizeMb = if (upd.release.sizeBytes > 0L) {
                        " • %.1f МБ".format(upd.release.sizeBytes / (1024.0 * 1024.0))
                    } else {
                        ""
                    }
                    BasicText(
                        text = "Файл: ${upd.release.apkName}$sizeMb",
                        style = qipTextStyle(size = 12.sp, color = QipColors.Sub),
                    )
                    Spacer(Modifier.height(4.dp))
                    BasicText(
                        text = "Перед установкой будет автоматически проверена контрольная сумма SHA-256. Профили и правила маршрутизации сохранятся.",
                        style = qipTextStyle(size = 12.sp, color = QipColors.Ink),
                    )
                    if (state.isBusy) {
                        Spacer(Modifier.height(4.dp))
                        BasicText(
                            text = "Во время установки активный VPN будет остановлен.",
                            style = qipTextStyle(size = 11.sp, weight = FontWeight.Bold, color = QipColors.Red),
                        )
                    }
                }
                is UpdateUiState.Downloading -> {
                    val ratio = if (upd.totalBytes > 0L) {
                        (upd.downloadedBytes.toFloat() / upd.totalBytes.toFloat()).coerceIn(0f, 1f)
                    } else {
                        0f
                    }
                    BasicText(
                        text = "Загрузка версии ${upd.release.version}…",
                        style = qipTextStyle(size = 13.sp, weight = FontWeight.Bold, color = QipColors.Blue),
                    )
                    Spacer(Modifier.height(8.dp))
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(20.dp)
                            .background(QipColors.White)
                            .retroSunken()
                            .padding(2.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .fillMaxHeight()
                                .fillMaxWidth(ratio.coerceAtLeast(0.02f))
                                .background(QipColors.Blue),
                        )
                    }
                    Spacer(Modifier.height(4.dp))
                    val doneMb = upd.downloadedBytes / (1024.0 * 1024.0)
                    val text = if (upd.totalBytes > 0L) {
                        "%.1f из %.1f МБ (%d%%)".format(
                            doneMb,
                            upd.totalBytes / (1024.0 * 1024.0),
                            (ratio * 100f).toInt(),
                        )
                    } else {
                        "%.1f МБ".format(doneMb)
                    }
                    BasicText(
                        text = text,
                        style = qipTextStyle(size = 11.sp, color = QipColors.Sub),
                    )
                }
                is UpdateUiState.ReadyToInstall -> {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        RetroSprite(RetroArt.ON, 16.dp, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        BasicText(
                            text = "Версия ${upd.release.version} скачана и проверена по SHA-256.",
                            style = qipTextStyle(size = 13.sp, weight = FontWeight.Bold, color = QipColors.Good),
                        )
                    }
                    Spacer(Modifier.height(4.dp))
                    BasicText(
                        text = "Нажмите «Установить», чтобы обновить приложение без потери настроек.",
                        style = qipTextStyle(size = 12.sp, color = QipColors.Ink),
                    )
                    if (state.isBusy) {
                        Spacer(Modifier.height(4.dp))
                        BasicText(
                            text = "Внимание: VPN будет автоматически остановлен перед запуском установщика.",
                            style = qipTextStyle(size = 11.sp, weight = FontWeight.Bold, color = QipColors.Red),
                        )
                    }
                }
                is UpdateUiState.Error -> {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        RetroSprite(RetroArt.OFF, 16.dp, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        BasicText(
                            text = upd.message,
                            style = qipTextStyle(size = 12.sp, color = QipColors.Red),
                        )
                    }
                }
            }
        }

        RetroHorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp, Alignment.End),
        ) {
            when (upd) {
                is UpdateUiState.Available -> {
                    RetroButton(
                        text = "Скачать и установить",
                        icon = RetroArt.ON,
                        isDefault = true,
                        onClick = actions::onStartUpdateDownload,
                        modifier = Modifier.weight(1f),
                    )
                    RetroButton(
                        text = "Позже",
                        onClick = actions::onDismissDialog,
                        modifier = Modifier.width(84.dp),
                    )
                }
                is UpdateUiState.Downloading -> {
                    RetroButton(
                        text = "Отмена",
                        onClick = actions::onCancelUpdateDownload,
                        modifier = Modifier.width(104.dp),
                    )
                }
                is UpdateUiState.ReadyToInstall -> {
                    RetroButton(
                        text = "Установить",
                        icon = RetroArt.ON,
                        isDefault = true,
                        onClick = actions::onInstallDownloadedUpdate,
                        modifier = Modifier.weight(1f),
                    )
                    RetroButton(
                        text = "Закрыть",
                        onClick = actions::onDismissDialog,
                        modifier = Modifier.width(96.dp),
                    )
                }
                is UpdateUiState.Error -> {
                    RetroButton(
                        text = "Повторить",
                        icon = RetroArt.SEARCH,
                        onClick = { actions.onCheckUpdate(silent = false) },
                        modifier = Modifier.weight(1f),
                    )
                    RetroButton(
                        text = "Закрыть",
                        onClick = actions::onDismissDialog,
                        modifier = Modifier.width(96.dp),
                    )
                }
                else -> {
                    RetroButton(
                        text = "Закрыть",
                        isDefault = true,
                        onClick = actions::onDismissDialog,
                        modifier = Modifier.width(104.dp),
                    )
                }
            }
        }
    }
}
