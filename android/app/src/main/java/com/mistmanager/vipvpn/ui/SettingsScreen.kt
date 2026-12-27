package com.mistmanager.vipvpn.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mistmanager.vipvpn.core.RoutePath
import com.mistmanager.vipvpn.core.Settings
import com.mistmanager.vipvpn.core.VpnMode

/**
 * QIP/ICQ retro Settings dialog faithfully matching docs/settings.png for Android.
 */
@Composable
fun SettingsScreen(
    state: UiState,
    actions: UiActions,
) {
    val busy = state.isBusy
    val base = state.settings
    val initialMode = base.mode.effectiveAndroidMode()

    var mode by remember(base) { mutableStateOf(initialMode) }
    var portText by remember(base) { mutableStateOf(base.port.toString()) }
    var mtuText by remember(base) { mutableStateOf(base.mtu.toString()) }
    var dns by remember(base) { mutableStateOf(base.dns) }
    var probe by remember(base) { mutableStateOf(base.probe) }
    var secureDns by remember(base) { mutableStateOf(base.secureDns) }
    var strict by remember(base) { mutableStateOf(base.strict) }
    var tlsRetry by remember(base) { mutableStateOf(base.tlsRetry) }
    var networkLock by remember(base) { mutableStateOf(base.networkLock) }
    var reserve by remember(base) { mutableStateOf(base.reserve) }
    var retry by remember(base) { mutableStateOf(base.retry) }
    var auto by remember(base) { mutableStateOf(base.auto) }

    var localError by remember { mutableStateOf<String?>(null) }

    val reserveOptions = remember(state.profiles) {
        buildList<Pair<String, List<Int>?>> {
            add("Не использовать" to null)
            state.profiles.forEachIndexed { idx, p ->
                add("${idx + 1}. ${p.name}" to p.identity().map { it.toInt() and 0xFF })
            }
        }
    }
    val selectedReserveIdx = reserveOptions.indexOfFirst { (_, id) -> id == reserve }.coerceAtLeast(0)

    RetroWindowDialog(
        title = "Настройки",
        icon = RetroArt.TOOLS,
        onDismiss = actions::onDismissDialog,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f, fill = false)
                .verticalScroll(rememberScrollState()),
        ) {
            // Mode group
            RetroGroupBox(title = "Режим работы") {
                RetroRadioButton(
                    selected = mode == VpnMode.Tun,
                    onClick = { mode = VpnMode.Tun },
                    label = "VPN (TUN)",
                    hint = "Весь телефон",
                    enabled = !busy,
                )
                RetroRadioButton(
                    selected = mode == VpnMode.Local,
                    onClick = { mode = VpnMode.Local },
                    label = "Локальный прокси",
                    hint = "HTTP и SOCKS5",
                    enabled = !busy,
                )
                RetroHorizontalDivider(modifier = Modifier.padding(vertical = 6.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    RetroButton(
                        text = "Маршруты",
                        icon = RetroArt.GLOBE,
                        onClick = { actions.onOpenDialog(ActiveDialog.Routes) },
                        modifier = Modifier.width(136.dp),
                    )
                    val routeLabel = if (state.settings.routes.default == RoutePath.Vpn) {
                        "Через VPN"
                    } else {
                        "Напрямую"
                    }
                    BasicText(
                        text = "$routeLabel  •  Правил — ${state.settings.routes.rules.size}",
                        style = qipTextStyle(size = 12.sp, color = QipColors.Blue),
                        modifier = Modifier.weight(1f),
                    )
                }
            }

            Spacer(Modifier.height(6.dp))

            // Network group
            RetroGroupBox(title = "Сеть") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        BasicText("Порт прокси", style = qipTextStyle(11.sp, color = QipColors.Sub))
                        Spacer(Modifier.height(2.dp))
                        RetroTextField(
                            value = portText,
                            onValueChange = { portText = it },
                            enabled = !busy,
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    Column(modifier = Modifier.weight(0.8f)) {
                        BasicText("MTU", style = qipTextStyle(11.sp, color = QipColors.Sub))
                        Spacer(Modifier.height(2.dp))
                        RetroTextField(
                            value = mtuText,
                            onValueChange = { mtuText = it },
                            enabled = !busy,
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    Column(modifier = Modifier.weight(1.2f)) {
                        BasicText("DNS", style = qipTextStyle(11.sp, color = QipColors.Sub))
                        Spacer(Modifier.height(2.dp))
                        RetroTextField(
                            value = dns,
                            onValueChange = { dns = it },
                            enabled = !busy,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
                Spacer(Modifier.height(6.dp))
                BasicText("Проверка HTTPS", style = qipTextStyle(11.sp, color = QipColors.Sub))
                Spacer(Modifier.height(2.dp))
                RetroTextField(
                    value = probe,
                    onValueChange = { probe = it },
                    enabled = !busy,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(4.dp))
                RetroCheckbox(
                    checked = secureDns,
                    onCheckedChange = { secureDns = it },
                    enabled = !busy,
                    label = "Шифровать DNS через HTTPS (DoH), в том числе для поиска сервера",
                )
            }

            Spacer(Modifier.height(6.dp))

            // Connection protection group
            RetroGroupBox(title = "Защита соединения") {
                RetroCheckbox(
                    checked = strict,
                    onCheckedChange = { strict = it },
                    enabled = !busy,
                    label = "Отклонять небезопасные ключи и отключённую проверку сертификата",
                )
                RetroCheckbox(
                    checked = tlsRetry,
                    onCheckedChange = { tlsRetry = it },
                    enabled = !busy,
                    label = "При сбое пробовать разделение TLS или другой uTLS для REALITY",
                )
                RetroCheckbox(
                    checked = networkLock,
                    onCheckedChange = { networkLock = it },
                    enabled = !busy && mode == VpnMode.Tun,
                    label = "Блокировать выход мимо VPN при обрыве (сохраняется для ПК/Android)",
                )
                Spacer(Modifier.height(6.dp))
                BasicText(
                    text = "Резервный сервер",
                    style = qipTextStyle(11.sp, color = QipColors.Sub),
                )
                Spacer(Modifier.height(2.dp))
                RetroDropdown(
                    items = reserveOptions,
                    selectedIndex = selectedReserveIdx,
                    enabled = !busy,
                    onSelect = { idx -> reserve = reserveOptions[idx].second },
                    labelOf = { it.first },
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(8.dp))
                RetroButton(
                    text = "Системная блокировка (Always-On VPN)",
                    icon = RetroArt.INFO,
                    fontSize = 11.sp,
                    onClick = actions::onOpenAlwaysOnVpnSettings,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(3.dp))
                BasicText(
                    text = "В системном меню Android включите «Постоянный VPN» и «Блокировать соединения без VPN», чтобы телефон не выходил в сеть мимо туннеля при обрыве.",
                    style = qipTextStyle(size = 11.sp, color = QipColors.Sub),
                )
            }

            Spacer(Modifier.height(6.dp))

            // General group
            RetroGroupBox(title = "Общие настройки") {
                RetroCheckbox(
                    checked = retry,
                    onCheckedChange = { retry = it },
                    enabled = !busy,
                    label = "Автоперезапуск ядра при сбое",
                )
                RetroCheckbox(
                    checked = auto,
                    onCheckedChange = { auto = it },
                    enabled = !busy,
                    label = "Подключаться при запуске VIP VPN",
                )
            }

            if (busy) {
                Spacer(Modifier.height(6.dp))
                BasicText(
                    text = "Отключите VPN, чтобы изменить сеть. Маршруты можно сохранить для следующего подключения.",
                    style = qipTextStyle(size = 11.sp, color = QipColors.Red),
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
            horizontalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            RetroButton(
                text = "По умолчанию",
                fontSize = 11.sp,
                enabled = !busy,
                onClick = {
                    val d = Settings()
                    mode = d.mode
                    portText = d.port.toString()
                    mtuText = d.mtu.toString()
                    dns = d.dns
                    probe = d.probe
                    secureDns = d.secureDns
                    strict = d.strict
                    tlsRetry = d.tlsRetry
                    networkLock = d.networkLock
                    reserve = null
                    retry = d.retry
                    auto = d.auto
                    localError = null
                },
                modifier = Modifier.weight(1.1f),
            )
            RetroButton(
                text = "Применить",
                icon = RetroArt.ON,
                isDefault = true,
                enabled = !busy,
                onClick = {
                    val parsedPort = portText.trim().toIntOrNull()
                    val parsedMtu = mtuText.trim().toIntOrNull()
                    if (parsedPort == null) {
                        localError = "Укажите порт прокси числом (1024–65535)."
                        return@RetroButton
                    }
                    if (parsedMtu == null) {
                        localError = "Укажите MTU числом (1280–1500)."
                        return@RetroButton
                    }
                    val candidate = state.settings.copy(
                        mode = mode,
                        port = parsedPort,
                        mtu = parsedMtu,
                        dns = dns.trim(),
                        probe = probe.trim(),
                        secureDns = secureDns,
                        strict = strict,
                        tlsRetry = tlsRetry,
                        networkLock = networkLock,
                        reserve = reserve,
                        retry = retry,
                        auto = auto,
                    )
                    val err = actions.onSaveSettings(candidate)
                    if (err != null) {
                        localError = err
                    } else {
                        actions.onDismissDialog()
                    }
                },
                modifier = Modifier.weight(1.1f),
            )
            RetroButton(
                text = "Отмена",
                onClick = actions::onDismissDialog,
                modifier = Modifier.weight(0.8f),
            )
        }
    }
}
