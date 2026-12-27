package com.mistmanager.vipvpn.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mistmanager.vipvpn.core.RussianAppsPreset

/**
 * QIP/ICQ retro dialog for picking apps that trigger automatic VPN pause.
 */
@Composable
fun AutoPauseAppsDialog(
    state: UiState,
    actions: UiActions,
    initialPackages: List<String> = state.settings.autoPausePackages,
    onConfirmPackages: (List<String>) -> Unit = {},
) {
    var selected by remember(initialPackages) { mutableStateOf(initialPackages.toSet()) }
    var query by remember { mutableStateOf("") }
    var showSystem by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        if (state.installedApps.isEmpty()) {
            actions.onLoadInstalledApps()
        }
    }

    val filtered = remember(state.installedApps, query, showSystem, selected) {
        val q = query.trim().lowercase()
        val installedPkgs = state.installedApps.mapTo(HashSet()) { it.packageName }
        val uninstalled = selected
            .filter { it !in installedPkgs }
            .map { pkg ->
                InstalledAppInfo(
                    packageName = pkg,
                    label = "$pkg (удалено)",
                    isSystem = false,
                )
            }
        (state.installedApps + uninstalled)
            .filter { app ->
                val isSelected = app.packageName in selected
                (isSelected || showSystem || !app.isSystem) &&
                    (q.isEmpty() ||
                        app.label.lowercase().contains(q) ||
                        app.packageName.lowercase().contains(q))
            }
            .sortedWith(
                compareByDescending<InstalledAppInfo> { it.packageName in selected }
                    .thenBy { it.label.lowercase() },
            )
    }

    fun togglePackage(pkg: String) {
        selected = if (pkg in selected) selected - pkg else selected + pkg
    }

    RetroWindowDialog(
        title = "Автопауза для приложений",
        icon = RetroArt.TOOLS,
        onDismiss = { actions.onOpenDialog(ActiveDialog.Settings) },
    ) {
        BasicText(
            text = "При открытии отмеченных приложений VPN полностью отключается, а при выходе включается обратно.",
            style = qipTextStyle(size = 12.sp, color = QipColors.Ink),
        )
        Spacer(Modifier.height(6.dp))

        RetroTextField(
            value = query,
            onValueChange = { query = it },
            placeholder = "Поиск по имени или пакету",
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(4.dp))

        RetroCheckbox(
            checked = showSystem,
            onCheckedChange = { showSystem = it },
            label = "Показать системные",
        )
        Spacer(Modifier.height(4.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            RetroButton(
                text = "Выбрать русские",
                icon = RetroArt.ON,
                fontSize = 11.sp,
                enabled = state.installedApps.isNotEmpty(),
                contentPadding = PaddingValues(horizontal = 6.dp, vertical = 4.dp),
                onClick = {
                    val detected = RussianAppsPreset.detectInstalledRussianApps(
                        state.installedApps.map { it.packageName },
                    )
                    selected = selected + detected
                },
                modifier = Modifier.weight(1.25f),
            )
            RetroButton(
                text = "Очистить",
                icon = RetroArt.REMOVE,
                fontSize = 11.sp,
                enabled = selected.isNotEmpty(),
                contentPadding = PaddingValues(horizontal = 6.dp, vertical = 4.dp),
                onClick = { selected = emptySet() },
                modifier = Modifier.weight(0.95f),
            )
        }
        Spacer(Modifier.height(6.dp))

        BasicText(
            text = "Отмечено: ${selected.size}",
            style = qipTextStyle(size = 12.sp, weight = FontWeight.Bold, color = QipColors.Blue),
        )
        Spacer(Modifier.height(4.dp))

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(260.dp)
                .background(QipColors.White)
                .retroSunken()
                .padding(2.dp),
        ) {
            if (filtered.isEmpty()) {
                Box(
                    modifier = Modifier.fillMaxWidth().padding(16.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    BasicText(
                        text = if (state.installedApps.isEmpty()) {
                            "Загрузка списка приложений…"
                        } else {
                            "Ничего не найдено"
                        },
                        style = qipTextStyle(size = 12.sp, color = QipColors.Sub),
                    )
                }
            } else {
                LazyColumn {
                    itemsIndexed(filtered, key = { _, app -> app.packageName }) { _, app ->
                        val isChecked = app.packageName in selected
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { togglePackage(app.packageName) }
                                .padding(horizontal = 6.dp, vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            RetroCheckbox(
                                checked = isChecked,
                                onCheckedChange = { togglePackage(app.packageName) },
                                label = "",
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                BasicText(
                                    text = app.label,
                                    style = qipTextStyle(
                                        size = 13.sp,
                                        weight = FontWeight.Bold,
                                        color = QipColors.Blue,
                                    ),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                BasicText(
                                    text = app.packageName,
                                    style = qipTextStyle(
                                        size = 11.sp,
                                        color = QipColors.Sub,
                                    ),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                    }
                }
            }
        }

        RetroHorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp, Alignment.End),
        ) {
            RetroButton(
                text = "Готово",
                icon = RetroArt.ON,
                isDefault = true,
                onClick = {
                    val sorted = selected.sorted()
                    onConfirmPackages(sorted)
                    actions.onSaveAutoPausePackages(sorted)
                },
                modifier = Modifier.width(106.dp),
            )
            RetroButton(
                text = "Отмена",
                onClick = { actions.onOpenDialog(ActiveDialog.Settings) },
                modifier = Modifier.width(92.dp),
            )
        }
    }
}
