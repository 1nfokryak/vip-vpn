package com.mistmanager.vipvpn.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mistmanager.vipvpn.BuildConfig
import com.mistmanager.vipvpn.R
import com.mistmanager.vipvpn.core.PROTOCOL_TYPES

@Composable
fun AboutScreen(
    state: UiState,
    actions: UiActions,
) {
    RetroWindowDialog(
        title = "О программе",
        icon = RetroArt.INFO,
        onDismiss = actions::onDismissDialog,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f, fill = false)
                .verticalScroll(rememberScrollState()),
        ) {
            // Sunken gradient header card matching src/ui/views.rs About page
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(
                        Brush.horizontalGradient(
                            listOf(QipColors.AboutGradStart, QipColors.White),
                        ),
                    )
                    .retroSunken()
                    .padding(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Image(
                    painter = painterResource(R.drawable.app_logo),
                    contentDescription = "VIP VPN",
                    contentScale = ContentScale.Fit,
                    modifier = Modifier.size(50.dp),
                )
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    BasicText(
                        text = "VIP VPN by mistmanager",
                        style = qipTextStyle(size = 16.sp, weight = FontWeight.Bold, color = QipColors.Blue),
                    )
                    Spacer(Modifier.height(3.dp))
                    BasicText(
                        text = "Версия ${BuildConfig.VERSION_NAME} • Android / sing-box 1.14.11",
                        style = qipTextStyle(size = 12.sp, color = QipColors.Sub),
                    )
                }
            }

            Spacer(Modifier.height(10.dp))

            BasicText(
                text = "Подключение",
                style = qipTextStyle(size = 13.sp, weight = FontWeight.Bold, color = QipColors.Ink),
            )
            Spacer(Modifier.height(4.dp))
            BasicText(
                text = "Нажмите кнопку с ключом, чтобы вставить ссылку, отсканировать QR-код или загрузить подписку. Кнопка с лупой проверяет связь без запуска туннеля. Зелёная стрелка или двойное нажатие на сервер подключает его; красный квадрат останавливает соединение.",
                style = qipTextStyle(size = 12.sp, color = QipColors.Ink),
            )

            Spacer(Modifier.height(8.dp))

            BasicText(
                text = "Поддерживаемые протоколы",
                style = qipTextStyle(size = 13.sp, weight = FontWeight.Bold, color = QipColors.Ink),
            )
            Spacer(Modifier.height(3.dp))
            BasicText(
                text = PROTOCOL_TYPES.joinToString(" · ") + " · WireGuard",
                style = qipTextStyle(size = 12.sp, color = QipColors.Blue),
            )

            Spacer(Modifier.height(8.dp))

            BasicText(
                text = "Резервный сервер, защита DNS (DoH) и маршруты приложений/сайтов находятся в «Настройках».",
                style = qipTextStyle(size = 12.sp, color = QipColors.Sub),
            )

            Spacer(Modifier.height(10.dp))

            RetroGroupBox(title = "Перенос конфигурации") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    RetroButton(
                        text = "Экспорт настроек (.json)",
                        icon = RetroArt.FILE,
                        fontSize = 11.sp,
                        onClick = actions::onExportSettings,
                        modifier = Modifier.weight(1f),
                    )
                    RetroButton(
                        text = "Импорт конфига (.json)",
                        icon = RetroArt.FOLDER,
                        enabled = !state.isBusy,
                        fontSize = 11.sp,
                        onClick = actions::onOpenFileImport,
                        modifier = Modifier.weight(1f),
                    )
                }
                Spacer(Modifier.height(6.dp))
                RetroButton(
                    text = "Экспорт профилей и настроек (.json)",
                    icon = RetroArt.KEY,
                    fontSize = 11.sp,
                    onClick = actions::onExportFullBundle,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }

        RetroHorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            RetroButton(
                text = if (state.updateState is UpdateUiState.Checking) "Проверка…" else "Проверить обновления",
                icon = RetroArt.SEARCH,
                enabled = state.updateState !is UpdateUiState.Checking && state.updateState !is UpdateUiState.Downloading,
                fontSize = 12.sp,
                onClick = { actions.onCheckUpdate(silent = false) },
                modifier = Modifier.weight(1f),
            )
            RetroButton(
                text = "Закрыть",
                isDefault = true,
                onClick = actions::onDismissDialog,
                modifier = Modifier.width(104.dp),
            )
        }
    }
}
