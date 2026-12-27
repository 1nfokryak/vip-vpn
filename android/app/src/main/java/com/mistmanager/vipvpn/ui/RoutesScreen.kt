package com.mistmanager.vipvpn.ui

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mistmanager.vipvpn.core.RoutePath
import com.mistmanager.vipvpn.core.VpnMode

/**
 * QIP/ICQ retro Routing dialog faithfully matching docs/routes.png for Android.
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
fun RoutesScreen(
    state: UiState,
    actions: UiActions,
) {
    var policy by remember(state.settings.routes) { mutableStateOf(state.settings.routes) }
    var ruleInput by remember { mutableStateOf("") }
    var searchQuery by remember { mutableStateOf("") }
    var selectedRuleIndex by remember { mutableIntStateOf(0) }
    var showAppPicker by remember { mutableStateOf(false) }
    var localError by remember { mutableStateOf<String?>(null) }

    val filteredIndices = remember(policy.rules, searchQuery) {
        val q = searchQuery.trim().lowercase()
        policy.rules.indices.filter { idx ->
            if (q.isEmpty()) true
            else {
                val r = policy.rules[idx]
                "${r.path.label} ${r.target.label} ${r.target.display}".lowercase().contains(q)
            }
        }
    }

    val isTun = state.settings.mode.effectiveAndroidMode() == VpnMode.Tun

    RetroWindowDialog(
        title = "Маршрутизация",
        icon = RetroArt.GLOBE,
        onDismiss = { actions.onOpenDialog(ActiveDialog.Settings) },
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f, fill = false)
                .verticalScroll(rememberScrollState()),
        ) {
            // Default route group
            RetroGroupBox(title = "Основной маршрут") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    BasicText("Остальной трафик", style = qipTextStyle(12.sp, color = QipColors.Ink))
                    RetroDropdown(
                        items = listOf(RoutePath.Vpn, RoutePath.Direct),
                        selectedIndex = if (policy.default == RoutePath.Vpn) 0 else 1,
                        onSelect = { idx ->
                            policy = policy.copy(default = if (idx == 0) RoutePath.Vpn else RoutePath.Direct)
                        },
                        labelOf = { it.label },
                        modifier = Modifier.weight(1f),
                    )
                }
                Spacer(Modifier.height(4.dp))
                BasicText(
                    text = if (isTun) {
                        "TUN  •  Все приложения"
                    } else {
                        "Только программы, настроенные на этот прокси"
                    },
                    style = qipTextStyle(
                        size = 11.sp,
                        color = if (isTun) QipColors.Blue else QipColors.Red,
                    ),
                )
                Spacer(Modifier.height(2.dp))
                BasicText(
                    text = if (policy.default == RoutePath.Vpn) {
                        "Сайт важнее IP, затем идут правила приложений и основной маршрут."
                    } else {
                        "Нераспознанные сайты и приложения пойдут напрямую. DNS в TUN остаётся в VPN."
                    },
                    style = qipTextStyle(
                        size = 11.sp,
                        color = if (policy.default == RoutePath.Vpn) QipColors.Sub else QipColors.Red,
                    ),
                )
            }

            Spacer(Modifier.height(6.dp))

            // Add rules group
            RetroGroupBox(title = "Добавить правила") {
                BasicText(
                    text = "Сайт, ссылка, IP, сеть или app:пакет  •  По одному в строке",
                    style = qipTextStyle(size = 11.sp, color = QipColors.Ink),
                )
                Spacer(Modifier.height(4.dp))
                RetroTextField(
                    value = ruleInput,
                    onValueChange = {
                        ruleInput = it
                        localError = null
                    },
                    singleLine = false,
                    minLines = 3,
                    maxLines = 4,
                    placeholder = "example.org\n=exact.example.org\n192.168.10.0/24",
                    modifier = Modifier.fillMaxWidth().height(68.dp),
                )
                Spacer(Modifier.height(6.dp))
                RetroButton(
                    text = "Выбрать приложение",
                    icon = RetroArt.FOLDER,
                    onClick = {
                        actions.onLoadInstalledApps()
                        showAppPicker = true
                    },
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    RetroButton(
                        text = "Через VPN",
                        icon = RetroArt.ON,
                        onClick = {
                            try {
                                val (next, lastIdx) = policy.insert(ruleInput, RoutePath.Vpn)
                                policy = next
                                ruleInput = ""
                                searchQuery = ""
                                selectedRuleIndex = lastIdx
                                localError = null
                            } catch (e: IllegalArgumentException) {
                                localError = e.message ?: "Проверьте формат правила."
                            }
                        },
                        modifier = Modifier.weight(1f),
                    )
                    RetroButton(
                        text = "Напрямую",
                        icon = RetroArt.ARROW,
                        onClick = {
                            try {
                                val (next, lastIdx) = policy.insert(ruleInput, RoutePath.Direct)
                                policy = next
                                ruleInput = ""
                                searchQuery = ""
                                selectedRuleIndex = lastIdx
                                localError = null
                            } catch (e: IllegalArgumentException) {
                                localError = e.message ?: "Проверьте формат правила."
                            }
                        },
                        modifier = Modifier.weight(1f),
                    )
                }
            }

            Spacer(Modifier.height(8.dp))

            // Rules header + search
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                BasicText(
                    text = "Правила (${filteredIndices.size}/${policy.rules.size})",
                    style = qipTextStyle(size = 12.sp, weight = FontWeight.Bold, color = QipColors.Blue),
                )
                Spacer(Modifier.weight(1f))
                RetroSprite(RetroArt.SEARCH, 15.dp, contentDescription = null)
                RetroTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    placeholder = "Поиск",
                    modifier = Modifier.width(125.dp),
                )
                RetroButton(
                    text = "",
                    icon = RetroArt.REMOVE,
                    contentDescription = "Очистить поиск",
                    minHeight = 30.dp,
                    contentPadding = PaddingValues(0.dp),
                    onClick = { searchQuery = "" },
                    modifier = Modifier.width(30.dp),
                )
            }

            Spacer(Modifier.height(4.dp))

            // Rules sunken list box
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(140.dp)
                    .background(QipColors.White)
                    .retroSunken()
                    .padding(2.dp),
            ) {
                if (filteredIndices.isEmpty()) {
                    Box(
                        modifier = Modifier.fillMaxWidth().padding(12.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        BasicText(
                            text = if (policy.rules.isEmpty()) "Правил нет" else "Ничего не найдено",
                            style = qipTextStyle(size = 12.sp, color = QipColors.Sub),
                        )
                    }
                } else {
                    LazyColumn {
                        itemsIndexed(
                            items = filteredIndices,
                            key = { _, ruleIdx ->
                                val r = policy.rules[ruleIdx]
                                "${r.target.label}|${r.target.display}|${r.path.name}|$ruleIdx"
                            },
                        ) { _, ruleIdx ->
                            val r = policy.rules[ruleIdx]
                            val selected = ruleIdx == selectedRuleIndex
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .background(if (selected) QipColors.Blue else QipColors.White)
                                    .combinedClickable(
                                        onClick = { selectedRuleIndex = ruleIdx },
                                        onDoubleClick = {
                                            selectedRuleIndex = ruleIdx
                                            val list = policy.rules.toMutableList()
                                            val cur = list[ruleIdx]
                                            list[ruleIdx] = cur.copy(
                                                path = if (cur.path == RoutePath.Vpn) RoutePath.Direct else RoutePath.Vpn,
                                            )
                                            policy = policy.copy(rules = list)
                                        },
                                    )
                                    .padding(horizontal = 6.dp, vertical = 5.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                BasicText(
                                    text = r.path.label,
                                    style = qipTextStyle(
                                        size = 11.sp,
                                        weight = FontWeight.Bold,
                                        color = if (selected) QipColors.White else if (r.path == RoutePath.Vpn) QipColors.Blue else QipColors.Good,
                                    ),
                                    modifier = Modifier.width(74.dp),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                BasicText(
                                    text = r.target.label,
                                    style = qipTextStyle(
                                        size = 11.sp,
                                        color = if (selected) QipColors.SelectedSub else QipColors.Sub,
                                    ),
                                    modifier = Modifier.width(72.dp),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                BasicText(
                                    text = r.target.display,
                                    style = qipTextStyle(
                                        size = 11.sp,
                                        color = if (selected) QipColors.White else QipColors.Ink,
                                    ),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f),
                                )
                            }
                        }
                    }
                }
            }

            Spacer(Modifier.height(6.dp))

            val hasSelection = selectedRuleIndex in policy.rules.indices && filteredIndices.contains(selectedRuleIndex)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                RetroButton(
                    text = "Сменить маршрут",
                    icon = RetroArt.ARROW,
                    enabled = hasSelection,
                    fontSize = 11.sp,
                    onClick = {
                        val list = policy.rules.toMutableList()
                        val cur = list[selectedRuleIndex]
                        list[selectedRuleIndex] = cur.copy(
                            path = if (cur.path == RoutePath.Vpn) RoutePath.Direct else RoutePath.Vpn,
                        )
                        policy = policy.copy(rules = list)
                    },
                    modifier = Modifier.weight(1.3f),
                )
                RetroButton(
                    text = "Удалить",
                    icon = RetroArt.REMOVE,
                    enabled = hasSelection,
                    fontSize = 11.sp,
                    onClick = {
                        val posInFiltered = filteredIndices.indexOf(selectedRuleIndex)
                        val list = policy.rules.toMutableList()
                        list.removeAt(selectedRuleIndex)
                        policy = policy.copy(rules = list)
                        val q = searchQuery.trim().lowercase()
                        val remainingFiltered = list.indices.filter { idx ->
                            if (q.isEmpty()) true
                            else {
                                val r = list[idx]
                                "${r.path.label} ${r.target.label} ${r.target.display}".lowercase().contains(q)
                            }
                        }
                        selectedRuleIndex = when {
                            remainingFiltered.isEmpty() -> -1
                            posInFiltered in remainingFiltered.indices -> remainingFiltered[posInFiltered]
                            else -> remainingFiltered.last()
                        }
                    },
                    modifier = Modifier.weight(1f),
                )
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
            verticalAlignment = Alignment.CenterVertically,
        ) {
            BasicText(
                text = if (state.isBusy) "Применится при следующем подключении." else "",
                style = qipTextStyle(size = 11.sp, color = QipColors.Blue),
                modifier = Modifier.weight(1f),
                maxLines = 2,
            )
            RetroButton(
                text = "Готово",
                icon = RetroArt.ON,
                isDefault = true,
                onClick = {
                    if (ruleInput.isNotBlank()) {
                        localError = "Выберите «Через VPN» или «Напрямую» для введённых строк либо очистите поле."
                        return@RetroButton
                    }
                    try {
                        policy.validate()
                        val err = actions.onSaveSettings(state.settings.copy(routes = policy))
                        if (err != null) {
                            localError = err
                        } else {
                            actions.onOpenDialog(ActiveDialog.Settings)
                        }
                    } catch (e: IllegalArgumentException) {
                        localError = e.message ?: "Проверьте правила маршрутизации."
                    }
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

    if (showAppPicker) {
        InstalledAppPickerDialog(
            apps = state.installedApps,
            onRefresh = actions::onLoadInstalledApps,
            onPick = { app ->
                ruleInput = buildString {
                    if (ruleInput.isNotBlank()) {
                        append(ruleInput.trimEnd())
                        append('\n')
                    }
                    append("app:")
                    append(app.packageName)
                }
                showAppPicker = false
            },
            onDismiss = { showAppPicker = false },
        )
    }
}

@Composable
private fun InstalledAppPickerDialog(
    apps: List<InstalledAppInfo>,
    onRefresh: () -> Unit,
    onPick: (InstalledAppInfo) -> Unit,
    onDismiss: () -> Unit,
) {
    var query by remember { mutableStateOf("") }
    var showSystem by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        if (apps.isEmpty()) onRefresh()
    }

    val filtered = remember(apps, query, showSystem) {
        val q = query.trim().lowercase()
        apps.filter { app ->
            (showSystem || !app.isSystem) &&
                (q.isEmpty() || app.label.lowercase().contains(q) || app.packageName.lowercase().contains(q))
        }.sortedBy { it.label.lowercase() }
    }

    RetroWindowDialog(
        title = "Выбор приложения",
        icon = RetroArt.PC,
        onDismiss = onDismiss,
    ) {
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
            label = "Показать системные приложения",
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
                Box(modifier = Modifier.fillMaxWidth().padding(16.dp), contentAlignment = Alignment.Center) {
                    BasicText(
                        text = if (apps.isEmpty()) "Загрузка списка приложений…" else "Ничего не найдено",
                        style = qipTextStyle(size = 12.sp, color = QipColors.Sub),
                    )
                }
            } else {
                LazyColumn {
                    itemsIndexed(filtered, key = { _, app -> app.packageName }) { _, app ->
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onPick(app) }
                                .padding(horizontal = 8.dp, vertical = 6.dp),
                        ) {
                            BasicText(
                                text = app.label,
                                style = qipTextStyle(size = 13.sp, weight = FontWeight.Bold, color = QipColors.Blue),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            BasicText(
                                text = app.packageName,
                                style = qipTextStyle(size = 11.sp, color = QipColors.Sub),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                }
            }
        }

        RetroHorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.End,
        ) {
            RetroButton(
                text = "Закрыть",
                isDefault = true,
                onClick = onDismiss,
                modifier = Modifier.width(100.dp),
            )
        }
    }
}
