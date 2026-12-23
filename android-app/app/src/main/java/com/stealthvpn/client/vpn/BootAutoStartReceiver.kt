package com.stealthvpn.client.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat
import com.stealthvpn.client.data.ConfigRepository

/**
 * Inicia automaticamente o motor StealthVPN ao ligar o celular (BOOT_COMPLETED) ou atualizar o app,
 * caso o usuário tenha ativado a opção "Iniciar Automaticamente com o Android".
 */
class BootAutoStartReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }

        val repo = ConfigRepository(context.applicationContext)
        val config = repo.loadConfig()

        val shouldStart = if (action == Intent.ACTION_BOOT_COMPLETED) {
            config.autoStartOnBoot
        } else {
            // Se o app foi atualizado enquanto estava conectado, religa automaticamente
            repo.isLastDesiredActive()
        }

        if (shouldStart && VpnService.prepare(context) == null) {
            val serviceIntent = Intent(context, StealthVpnService::class.java).apply {
                this.action = StealthVpnService.ACTION_CONNECT
            }
            runCatching {
                ContextCompat.startForegroundService(context, serviceIntent)
            }
        }
    }
}
