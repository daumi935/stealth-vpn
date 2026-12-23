package com.stealthvpn.client.vpn

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import com.stealthvpn.client.MainActivity
import com.stealthvpn.client.model.ConnectionStatus
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Botão Rápido (Quick Settings Tile) na barra de notificações do Android
 * para ligar/desligar o StealthVPN com 1 toque de qualquer tela (ex.: direto de dentro do TikTok).
 */
class StealthTileService : TileService() {

    private val tileScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var stateCollectorJob: Job? = null

    override fun onStartListening() {
        super.onStartListening()
        syncTileWithState(StealthVpnService.telemetry.value.status)

        stateCollectorJob?.cancel()
        stateCollectorJob = tileScope.launch {
            StealthVpnService.telemetry.collect { state ->
                syncTileWithState(state.status)
            }
        }
    }

    override fun onStopListening() {
        stateCollectorJob?.cancel()
        stateCollectorJob = null
        super.onStopListening()
    }

    override fun onClick() {
        super.onClick()
        val currentStatus = StealthVpnService.telemetry.value.status
        val isActive = currentStatus == ConnectionStatus.CONNECTED ||
            currentStatus == ConnectionStatus.CONNECTING

        if (isActive) {
            val stopIntent = Intent(this, StealthVpnService::class.java).apply {
                action = StealthVpnService.ACTION_DISCONNECT
            }
            startService(stopIntent)
            syncTileWithState(ConnectionStatus.DISCONNECTED)
            return
        }

        // Se a permissão de VPN já foi concedida antes, liga o motor instantaneamente em background!
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent == null) {
            val startIntent = Intent(this, StealthVpnService::class.java).apply {
                action = StealthVpnService.ACTION_CONNECT
            }
            ContextCompat.startForegroundService(this, startIntent)
            syncTileWithState(ConnectionStatus.CONNECTING)
        } else {
            // Primeira vez (sem permissão VPN ainda): abre a MainActivity para autorizar
            val openAppIntent = Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pi = PendingIntent.getActivity(
                    this,
                    99,
                    openAppIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(openAppIntent)
            }
        }
    }

    override fun onDestroy() {
        tileScope.cancel()
        super.onDestroy()
    }

    private fun syncTileWithState(status: ConnectionStatus) {
        val tile = qsTile ?: return
        when (status) {
            ConnectionStatus.CONNECTED -> {
                tile.state = Tile.STATE_ACTIVE
                tile.label = "StealthVPN ON"
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = "Anti-DPI Ativo"
                }
            }

            ConnectionStatus.CONNECTING -> {
                tile.state = Tile.STATE_ACTIVE
                tile.label = "Conectando..."
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = "Iniciando TUN"
                }
            }

            ConnectionStatus.DISCONNECTED, ConnectionStatus.ERROR -> {
                tile.state = Tile.STATE_INACTIVE
                tile.label = "StealthVPN"
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    tile.subtitle = "Desativado"
                }
            }
        }
        tile.updateTile()
    }
}
