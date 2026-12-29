package com.mistmanager.vipvpn.engine

import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import com.mistmanager.vipvpn.MainActivity
import com.mistmanager.vipvpn.VipVpnApp
import com.mistmanager.vipvpn.ui.VpnStatus
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class VipQuickTileService : TileService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var collectJob: Job? = null

    override fun onStartListening() {
        super.onStartListening()
        collectJob?.cancel()
        collectJob = scope.launch {
            combine(VpnEngineBus.status, VpnEngineBus.statusText) { status, text ->
                status to text
            }.collect { (status, text) ->
                updateTile(status, text)
            }
        }
    }

    override fun onStopListening() {
        collectJob?.cancel()
        collectJob = null
        super.onStopListening()
    }

    override fun onDestroy() {
        collectJob?.cancel()
        collectJob = null
        scope.cancel()
        super.onDestroy()
    }

    override fun onClick() {
        super.onClick()
        if (isLocked) {
            unlockAndRun { handleToggle() }
        } else {
            handleToggle()
        }
    }

    private fun handleToggle() {
        val status = VpnEngineBus.status.value
        if (status is VpnStatus.Paused) {
            runCatching {
                ContextCompat.startForegroundService(this, VipVpnService.resumeIntent(this))
            }
            return
        }
        val active = status is VpnStatus.Connected ||
            status is VpnStatus.Connecting ||
            status is VpnStatus.Degraded

        if (active) {
            runCatching {
                startService(VipVpnService.stopIntent(this))
            }
            return
        }

        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            val openMain = Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
            }
            runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    startActivityAndCollapse(
                        android.app.PendingIntent.getActivity(
                            this,
                            0,
                            openMain,
                            android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE,
                        ),
                    )
                } else {
                    // До API 34 перегрузки с PendingIntent нет.
                    @Suppress("DEPRECATION", "StartActivityAndCollapseDeprecated")
                    startActivityAndCollapse(openMain)
                }
            }
            return
        }

        val app = application as? VipVpnApp
        scope.launch {
            val selected = withContext(Dispatchers.IO) {
                runCatching { app?.store?.loadState()?.selected ?: 0 }.getOrDefault(0)
            }
            runCatching {
                ContextCompat.startForegroundService(
                    this@VipQuickTileService,
                    VipVpnService.startIntent(this@VipQuickTileService, selected),
                )
            }
        }
    }

    private fun updateTile(status: VpnStatus, text: String) {
        val tile = qsTile ?: return
        tile.label = "VIP VPN"
        tile.state = when (status) {
            is VpnStatus.Connected -> Tile.STATE_ACTIVE
            is VpnStatus.Paused -> Tile.STATE_INACTIVE
            else -> Tile.STATE_INACTIVE
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = when (status) {
                is VpnStatus.Connected -> "${status.pingMs} мс"
                is VpnStatus.Paused -> "Пауза"
                else -> text
            }
        }
        tile.updateTile()
    }
}
