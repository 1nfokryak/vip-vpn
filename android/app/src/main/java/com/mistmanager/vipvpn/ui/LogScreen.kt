package com.mistmanager.vipvpn.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

@Composable
fun LogScreen(
    state: UiState,
    actions: UiActions,
) {
    RetroWindowDialog(
        title = "Журнал",
        icon = RetroArt.FILE,
        onDismiss = actions::onDismissDialog,
    ) {
        // Header status strip matching src/ui/views.rs
        Row(
            modifier = Modifier.fillMaxWidth().padding(bottom = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            RetroSprite(RetroArt.PC, 16.dp, contentDescription = null)
            Spacer(Modifier.width(6.dp))
            val displayPort = (state.status as? VpnStatus.Connected)?.localPort
                ?.takeIf { it in 1..65535 }
                ?: state.settings.port
            BasicText(
                text = "127.0.0.1:$displayPort",
                style = qipTextStyle(size = 12.sp, color = QipColors.Blue),
            )
            Spacer(Modifier.width(12.dp))
            BasicText(
                text = state.statusText,
                style = qipTextStyle(
                    size = 12.sp,
                    weight = FontWeight.Bold,
                    color = if (state.isConnected) QipColors.Good else QipColors.Sub,
                ),
            )
        }

        val logText = if (state.logs.isEmpty()) {
            "Журнал пуст."
        } else {
            state.logs.joinToString("\n")
        }

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(290.dp)
                .background(QipColors.White)
                .retroSunken()
                .padding(6.dp)
                .verticalScroll(rememberScrollState()),
        ) {
            BasicText(
                text = logText,
                style = qipTextStyle(
                    size = 11.sp,
                    color = QipColors.Ink,
                    fontFamily = FontFamily.Monospace,
                ),
            )
        }

        Spacer(Modifier.height(8.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            RetroButton(
                text = "Копировать",
                icon = RetroArt.FILE,
                enabled = state.logs.isNotEmpty(),
                onClick = actions::onCopyLogs,
                modifier = Modifier.weight(1.1f),
            )
            RetroButton(
                text = "Очистить",
                icon = RetroArt.REMOVE,
                enabled = state.logs.isNotEmpty(),
                onClick = actions::onClearLogs,
                modifier = Modifier.weight(1f),
            )
            RetroButton(
                text = "Закрыть",
                isDefault = true,
                onClick = actions::onDismissDialog,
                modifier = Modifier.weight(0.9f),
            )
        }
    }
}
