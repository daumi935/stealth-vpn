package com.stealthvpn.client

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.stealthvpn.client.data.ConfigRepository
import com.stealthvpn.client.model.ConnectionStatus
import com.stealthvpn.client.model.InstalledAppInfo
import com.stealthvpn.client.model.ServerlessConfig
import com.stealthvpn.client.ui.VpnMainScreen
import com.stealthvpn.client.ui.theme.StealthVpnTheme
import com.stealthvpn.client.vpn.StealthVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {

    private lateinit var repository: ConfigRepository
    private var currentConfigState by mutableStateOf(ServerlessConfig())
    private var installedAppsState by mutableStateOf<List<InstalledAppInfo>>(emptyList())

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            launchVpnForegroundService()
        } else {
            StealthVpnService.appendLog("Permissão de VPN negada pelo usuário.")
            Toast.makeText(this, "Autorize a VPN local para ativar o desbloqueio.", Toast.LENGTH_SHORT).show()
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) {
        prepareAndStartVpn()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        repository = ConfigRepository(applicationContext)
        currentConfigState = repository.loadConfig()

        // Carrega a lista de apps instalados em background sem travar a abertura da UI
        lifecycleScope.launch(Dispatchers.IO) {
            val apps = repository.queryLaunchableApps()
            withContext(Dispatchers.Main) {
                installedAppsState = apps
            }
        }

        setContent {
            StealthVpnTheme {
                val telemetry by StealthVpnService.telemetry.collectAsState()

                VpnMainScreen(
                    config = currentConfigState,
                    telemetry = telemetry,
                    installedApps = installedAppsState,
                    onConfigChange = { updated ->
                        currentConfigState = updated
                        repository.saveConfig(updated)
                    },
                    onToggleConnection = {
                        val isRunning = telemetry.status == ConnectionStatus.CONNECTED ||
                            telemetry.status == ConnectionStatus.CONNECTING
                        if (isRunning) {
                            requestStopVpn()
                        } else {
                            requestStartVpn()
                        }
                    },
                    onRunSelfTest = { requestSelfTest() },
                    onClearLogs = { StealthVpnService.clearLogs() }
                )
            }
        }
    }

    private fun requestStartVpn() {
        repository.saveConfig(currentConfigState)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            prepareAndStartVpn()
        }
    }

    private fun prepareAndStartVpn() {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            launchVpnForegroundService()
        }
    }

    private fun launchVpnForegroundService() {
        val serviceIntent = Intent(this, StealthVpnService::class.java).apply {
            action = StealthVpnService.ACTION_CONNECT
        }
        ContextCompat.startForegroundService(this, serviceIntent)
    }

    private fun requestStopVpn() {
        val stopIntent = Intent(this, StealthVpnService::class.java).apply {
            action = StealthVpnService.ACTION_DISCONNECT
        }
        startService(stopIntent)
    }

    private fun requestSelfTest() {
        val testIntent = Intent(this, StealthVpnService::class.java).apply {
            action = StealthVpnService.ACTION_SELF_TEST
        }
        startService(testIntent)
    }
}
