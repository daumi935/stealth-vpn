package com.stealthvpn.client.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.ArrowDownward
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.NetworkCheck
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.RadioButtonUnchecked
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.stealthvpn.client.model.BypassMode
import com.stealthvpn.client.model.ConnectionStatus
import com.stealthvpn.client.model.DohProvider
import com.stealthvpn.client.model.DpiSplitStrategy
import com.stealthvpn.client.model.InstalledAppInfo
import com.stealthvpn.client.model.ServerlessConfig
import com.stealthvpn.client.model.SplitTunnelMode
import com.stealthvpn.client.model.VpnTelemetryState
import com.stealthvpn.client.ui.theme.AmberWarning
import com.stealthvpn.client.ui.theme.CoralError
import com.stealthvpn.client.ui.theme.CyanAccent
import com.stealthvpn.client.ui.theme.EmeraldAccent
import com.stealthvpn.client.ui.theme.ObsidianBg
import com.stealthvpn.client.ui.theme.SlateCard
import com.stealthvpn.client.ui.theme.SlateCardBorder
import com.stealthvpn.client.ui.theme.TextMuted
import com.stealthvpn.client.ui.theme.TextPrimary
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.Locale

@Composable
fun VpnMainScreen(
    config: ServerlessConfig,
    telemetry: VpnTelemetryState,
    installedApps: List<InstalledAppInfo>,
    onConfigChange: (ServerlessConfig) -> Unit,
    onToggleConnection: () -> Unit,
    onRunSelfTest: () -> Unit,
    onClearLogs: () -> Unit
) {
    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    val clipboardManager = LocalClipboardManager.current

    var showAdvanced by remember { mutableStateOf(false) }
    var showLogs by remember { mutableStateOf(false) }
    var showAppPickerDialog by remember { mutableStateOf(false) }

    val isActiveSession = telemetry.status == ConnectionStatus.CONNECTED ||
        telemetry.status == ConnectionStatus.CONNECTING

    var elapsedSec by remember { mutableLongStateOf(0L) }
    LaunchedEffect(telemetry.connectedSinceEpochMs, telemetry.status) {
        val start = telemetry.connectedSinceEpochMs
        if (telemetry.status == ConnectionStatus.CONNECTED && start != null) {
            while (true) {
                elapsedSec = ((System.currentTimeMillis() - start) / 1000L).coerceAtLeast(0L)
                delay(1000L)
            }
        } else {
            elapsedSec = 0L
        }
    }

    val statusColor by animateColorAsState(
        targetValue = when (telemetry.status) {
            ConnectionStatus.CONNECTED -> EmeraldAccent
            ConnectionStatus.CONNECTING -> AmberWarning
            ConnectionStatus.ERROR -> CoralError
            ConnectionStatus.DISCONNECTED -> CyanAccent
        },
        label = "statusColor"
    )

    Scaffold(
        containerColor = ObsidianBg,
        snackbarHost = { SnackbarHost(snackbarHostState) }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .statusBarsPadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp, vertical = 12.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            // Cabeçalho v3.0
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = EmeraldAccent.copy(alpha = 0.15f),
                        border = BorderStroke(1.dp, EmeraldAccent.copy(alpha = 0.4f))
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Shield,
                            contentDescription = null,
                            tint = EmeraldAccent,
                            modifier = Modifier.padding(8.dp).size(24.dp)
                        )
                    }
                    Spacer(Modifier.width(10.dp))
                    Column {
                        Text(
                            text = "StealthVPN Local v3.0",
                            color = TextPrimary,
                            fontSize = 19.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "Anti-DPI Turbo • Sem Servidor",
                            color = EmeraldAccent,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Medium
                        )
                    }
                }

                if (telemetry.status == ConnectionStatus.CONNECTED) {
                    OutlinedButton(
                        onClick = {
                            onRunSelfTest()
                            showLogs = true
                        },
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, EmeraldAccent.copy(alpha = 0.5f))
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.NetworkCheck,
                            contentDescription = null,
                            tint = EmeraldAccent,
                            modifier = Modifier.size(16.dp)
                        )
                        Spacer(Modifier.width(6.dp))
                        Text("Autoteste", fontSize = 12.sp, color = TextPrimary)
                    }
                }
            }

            Spacer(Modifier.height(16.dp))

            // Badge de Status
            Surface(
                shape = RoundedCornerShape(50),
                color = statusColor.copy(alpha = 0.14f),
                border = BorderStroke(1.dp, statusColor.copy(alpha = 0.45f))
            ) {
                Text(
                    text = when (telemetry.status) {
                        ConnectionStatus.CONNECTED -> "PROTEGIDO • TUN LAYER-3 ANTI-DPI ATIVO"
                        ConnectionStatus.CONNECTING -> "ATIVANDO MOTOR LAYER-3..."
                        ConnectionStatus.ERROR -> "ERRO AO INICIAR"
                        ConnectionStatus.DISCONNECTED -> "PRONTO PARA CONECTAR (1 TOQUE)"
                    },
                    color = statusColor,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp)
                )
            }

            Spacer(Modifier.height(18.dp))

            PowerConnectOrb(
                status = telemetry.status,
                accentColor = statusColor,
                onClick = onToggleConnection
            )

            Spacer(Modifier.height(12.dp))

            if (telemetry.status == ConnectionStatus.CONNECTED) {
                Text(
                    text = formatDuration(elapsedSec),
                    color = TextPrimary,
                    fontSize = 24.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold
                )
            }

            Text(
                text = telemetry.statusDetail,
                color = TextMuted,
                fontSize = 13.sp,
                textAlign = TextAlign.Center,
                modifier = Modifier.padding(horizontal = 16.dp)
            )

            // Barra de Velocidade em Tempo Real (Download / Upload)
            if (telemetry.status == ConnectionStatus.CONNECTED) {
                Spacer(Modifier.height(14.dp))
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = SlateCard,
                    border = BorderStroke(1.dp, SlateCardBorder),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 10.dp, horizontal = 16.dp),
                        horizontalArrangement = Arrangement.SpaceEvenly,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = Icons.Rounded.ArrowDownward,
                                contentDescription = null,
                                tint = EmeraldAccent,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(6.dp))
                            Column {
                                Text("Download", color = TextMuted, fontSize = 11.sp)
                                Text(
                                    text = "${formatBytes(telemetry.downloadSpeedBps)}/s",
                                    color = TextPrimary,
                                    fontSize = 14.sp,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                        }

                        Box(
                            modifier = Modifier
                                .width(1.dp)
                                .height(28.dp)
                                .background(SlateCardBorder)
                        )

                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = Icons.Rounded.ArrowUpward,
                                contentDescription = null,
                                tint = CyanAccent,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(6.dp))
                            Column {
                                Text("Upload", color = TextMuted, fontSize = 11.sp)
                                Text(
                                    text = "${formatBytes(telemetry.uploadSpeedBps)}/s",
                                    color = TextPrimary,
                                    fontSize = 14.sp,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                        }
                    }
                }
            }

            // Chips dos Últimos Domínios SNI Desbloqueados
            if (telemetry.recentDomains.isNotEmpty()) {
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Liberados:",
                        color = TextMuted,
                        fontSize = 11.sp,
                        modifier = Modifier.padding(end = 2.dp)
                    )
                    telemetry.recentDomains.forEach { domain ->
                        Surface(
                            shape = RoundedCornerShape(50),
                            color = EmeraldAccent.copy(alpha = 0.12f),
                            border = BorderStroke(1.dp, EmeraldAccent.copy(alpha = 0.35f))
                        ) {
                            Text(
                                text = domain,
                                color = EmeraldAccent,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                            )
                        }
                    }
                }
            }

            Spacer(Modifier.height(14.dp))

            // Grade 2x2 de Telemetria
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                TelemetryMetricCard(
                    modifier = Modifier.weight(1f),
                    icon = Icons.Rounded.Bolt,
                    iconTint = EmeraldAccent,
                    label = "SNI Fragmentados",
                    primaryValue = "${telemetry.dpiConnectionsFragmented}",
                    subValue = "TCP: ${telemetry.activeTcpSessions} • QUIC: ${telemetry.quicBlockedCount}"
                )
                TelemetryMetricCard(
                    modifier = Modifier.weight(1f),
                    icon = Icons.Rounded.Dns,
                    iconTint = CyanAccent,
                    label = "DNS Keep-Alive",
                    primaryValue = "${telemetry.dnsQueriesResolved}",
                    subValue = "Cache: ${telemetry.dnsCacheHits} hits"
                )
            }

            Spacer(Modifier.height(10.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                TelemetryMetricCard(
                    modifier = Modifier.weight(1f),
                    icon = Icons.Rounded.Speed,
                    iconTint = AmberWarning,
                    label = "Latência DoH 443",
                    primaryValue = telemetry.dohLatencyMs?.let { "${it} ms" } ?: "—",
                    subValue = if (telemetry.activeDohProviderName != "—") telemetry.activeDohProviderName else config.dohProvider.displayName
                )
                TelemetryMetricCard(
                    modifier = Modifier.weight(1f),
                    icon = Icons.Rounded.Shield,
                    iconTint = CyanAccent,
                    label = "Dados Protegidos",
                    primaryValue = formatBytes(telemetry.bytesIn + telemetry.bytesOut),
                    subValue = "↓ ${formatBytes(telemetry.bytesIn)} • ↑ ${formatBytes(telemetry.bytesOut)}"
                )
            }

            Spacer(Modifier.height(16.dp))

            // Card de Seletor de Aplicativos (Split Tunneling)
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = SlateCard),
                border = BorderStroke(1.dp, SlateCardBorder)
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = Icons.Rounded.Apps,
                                contentDescription = null,
                                tint = CyanAccent,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(8.dp))
                            Column {
                                Text(
                                    text = "Filtro por Aplicativo (Split Tunnel)",
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 14.sp,
                                    color = TextPrimary
                                )
                                Text(
                                    text = when (config.splitTunnelMode) {
                                        SplitTunnelMode.ALL_APPS -> "Protegendo todos os apps do celular"
                                        SplitTunnelMode.EXCLUDE_SELECTED -> "Ignorando ${config.selectedPackages.size} app(s) (ex.: Bancos)"
                                        SplitTunnelMode.ONLY_SELECTED -> "Ativo apenas em ${config.selectedPackages.size} app(s)"
                                    },
                                    fontSize = 11.sp,
                                    color = TextMuted
                                )
                            }
                        }

                        OutlinedButton(
                            onClick = { showAppPickerDialog = true },
                            enabled = !isActiveSession,
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, CyanAccent.copy(alpha = 0.5f))
                        ) {
                            Text("Escolher", fontSize = 12.sp, color = TextPrimary)
                        }
                    }
                }
            }

            Spacer(Modifier.height(14.dp))

            // Card de Modo e Provedor DoH
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = SlateCard),
                border = BorderStroke(1.dp, SlateCardBorder)
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = Icons.Rounded.Lock,
                                contentDescription = null,
                                tint = EmeraldAccent,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = "Modo de Desbloqueio Local",
                                fontWeight = FontWeight.SemiBold,
                                fontSize = 15.sp,
                                color = TextPrimary
                            )
                        }
                        if (isActiveSession) {
                            Text("Desconecte para editar", fontSize = 11.sp, color = TextMuted)
                        }
                    }

                    Spacer(Modifier.height(10.dp))

                    BypassMode.entries.forEach { mode ->
                        val selected = config.mode == mode
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = if (selected) EmeraldAccent.copy(alpha = 0.12f) else Color(0xFF0B101D),
                            border = BorderStroke(
                                1.dp,
                                if (selected) EmeraldAccent.copy(alpha = 0.6f) else SlateCardBorder
                            ),
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 4.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .clickable(enabled = !isActiveSession) {
                                    onConfigChange(config.copy(mode = mode))
                                }
                        ) {
                            Row(
                                modifier = Modifier.padding(12.dp),
                                verticalAlignment = Alignment.Top
                            ) {
                                Icon(
                                    imageVector = if (selected) Icons.Rounded.CheckCircle else Icons.Rounded.RadioButtonUnchecked,
                                    contentDescription = null,
                                    tint = if (selected) EmeraldAccent else TextMuted,
                                    modifier = Modifier.size(20.dp)
                                )
                                Spacer(Modifier.width(10.dp))
                                Column {
                                    Text(
                                        text = mode.title,
                                        color = TextPrimary,
                                        fontWeight = FontWeight.SemiBold,
                                        fontSize = 13.sp
                                    )
                                    Spacer(Modifier.height(2.dp))
                                    Text(
                                        text = mode.description,
                                        color = TextMuted,
                                        fontSize = 11.sp,
                                        lineHeight = 15.sp
                                    )
                                }
                            }
                        }
                    }

                    Spacer(Modifier.height(14.dp))

                    Text(
                        text = "Resolvedor HTTPS Keep-Alive (Porta 443 Direto por IP)",
                        color = TextPrimary,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 13.sp
                    )
                    Spacer(Modifier.height(8.dp))

                    DohProvider.entries.forEach { provider ->
                        val selected = config.dohProvider == provider
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .clickable(enabled = !isActiveSession) {
                                    onConfigChange(config.copy(dohProvider = provider))
                                }
                                .padding(vertical = 7.dp, horizontal = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(
                                    imageVector = if (selected) Icons.Rounded.CheckCircle else Icons.Rounded.RadioButtonUnchecked,
                                    contentDescription = null,
                                    tint = if (selected) CyanAccent else TextMuted,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(Modifier.width(10.dp))
                                Column {
                                    Text(
                                        text = provider.displayName,
                                        color = TextPrimary,
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.Medium
                                    )
                                    Text(
                                        text = provider.subtitle,
                                        color = TextMuted,
                                        fontSize = 11.sp
                                    )
                                }
                            }
                            Text(
                                text = provider.bootstrapIps.first(),
                                color = CyanAccent,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    }

                    Spacer(Modifier.height(8.dp))

                    // Ajustes Avançados Anti-DPI & Sistema
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .clickable { showAdvanced = !showAdvanced }
                            .padding(vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = Icons.Rounded.Tune,
                                contentDescription = null,
                                tint = CyanAccent,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = "Ajustes Avançados (Anti-DPI, Rede Local, Boot)",
                                color = CyanAccent,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.Medium
                            )
                        }
                        Icon(
                            imageVector = if (showAdvanced) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                            contentDescription = null,
                            tint = CyanAccent
                        )
                    }

                    if (showAdvanced) {
                        HorizontalDivider(color = SlateCardBorder, modifier = Modifier.padding(vertical = 6.dp))

                        DpiSplitStrategy.entries.forEach { strategy ->
                            val selected = config.dpiStrategy == strategy
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(8.dp))
                                    .clickable(enabled = !isActiveSession) {
                                        onConfigChange(config.copy(dpiStrategy = strategy))
                                    }
                                    .padding(vertical = 6.dp, horizontal = 2.dp),
                                verticalAlignment = Alignment.Top
                            ) {
                                Icon(
                                    imageVector = if (selected) Icons.Rounded.CheckCircle else Icons.Rounded.RadioButtonUnchecked,
                                    contentDescription = null,
                                    tint = if (selected) EmeraldAccent else TextMuted,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(Modifier.width(8.dp))
                                Column {
                                    Text(strategy.title, color = TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                                    Text(strategy.subtitle, color = TextMuted, fontSize = 11.sp, lineHeight = 14.sp)
                                }
                            }
                        }

                        HorizontalDivider(color = SlateCardBorder, modifier = Modifier.padding(vertical = 6.dp))

                        SettingToggleRow(
                            title = "Forçar QUIC (UDP 443) para TLS TCP",
                            subtitle = "Essencial para TikTok, YouTube e Instagram passarem pelo Anti-DPI",
                            checked = config.blockQuicUdp443,
                            enabled = !isActiveSession,
                            onCheckedChange = { onConfigChange(config.copy(blockQuicUdp443 = it)) }
                        )

                        SettingToggleRow(
                            title = "Bloquear Vazamento IPv6 (Forçar IPv4)",
                            subtitle = "Impede apps de vazarem pelo DNS/firewall IPv6 do roteador Wi-Fi",
                            checked = config.forceIpv4OverTunnel,
                            enabled = !isActiveSession,
                            onCheckedChange = { onConfigChange(config.copy(forceIpv4OverTunnel = it)) }
                        )

                        SettingToggleRow(
                            title = "Liberar Rede Local (TV / Chromecast / Impressora)",
                            subtitle = "Permite acessar dispositivos 192.168.x.x na mesma rede Wi-Fi",
                            checked = config.bypassLocalLan,
                            enabled = !isActiveSession,
                            onCheckedChange = { onConfigChange(config.copy(bypassLocalLan = it)) }
                        )

                        SettingToggleRow(
                            title = "Iniciar Automaticamente ao Ligar o Celular",
                            subtitle = "Ativa a proteção sozinho após reiniciar o Android",
                            checked = config.autoStartOnBoot,
                            enabled = !isActiveSession,
                            onCheckedChange = { onConfigChange(config.copy(autoStartOnBoot = it)) }
                        )

                        SettingToggleRow(
                            title = "Failover Automático de DNS",
                            subtitle = "Alterna entre Cloudflare, Google e Quad9 se um IP falhar",
                            checked = config.autoFailoverDoh,
                            enabled = !isActiveSession,
                            onCheckedChange = { onConfigChange(config.copy(autoFailoverDoh = it)) }
                        )

                        SettingToggleRow(
                            title = "Exibir Domínios SNI nos Logs",
                            subtitle = "Registra cada domínio fragmentado em tempo real nos logs",
                            checked = config.logDomains,
                            enabled = !isActiveSession,
                            onCheckedChange = { onConfigChange(config.copy(logDomains = it)) }
                        )
                    }
                }
            }

            Spacer(Modifier.height(14.dp))

            // Card de Logs
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = SlateCard),
                border = BorderStroke(1.dp, SlateCardBorder)
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { showLogs = !showLogs },
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = Icons.Rounded.Terminal,
                                contentDescription = null,
                                tint = TextMuted,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = "Diagnóstico & Logs (${telemetry.logs.size})",
                                fontWeight = FontWeight.Medium,
                                fontSize = 14.sp,
                                color = TextPrimary
                            )
                        }
                        Icon(
                            imageVector = if (showLogs) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                            contentDescription = null,
                            tint = TextMuted
                        )
                    }

                    if (showLogs) {
                        Spacer(Modifier.height(10.dp))
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = 90.dp, max = 210.dp)
                                .clip(RoundedCornerShape(10.dp))
                                .background(Color(0xFF050811))
                                .padding(10.dp)
                                .verticalScroll(rememberScrollState())
                        ) {
                            Text(
                                text = if (telemetry.logs.isEmpty()) {
                                    "Toque em CONECTAR para iniciar o motor Layer-3."
                                } else {
                                    telemetry.logs.joinToString("\n")
                                },
                                color = Color(0xFFA7F3D0),
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                                lineHeight = 16.sp
                            )
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.End
                        ) {
                            TextButton(
                                onClick = {
                                    clipboardManager.setText(AnnotatedString(telemetry.logs.joinToString("\n")))
                                    scope.launch { snackbarHostState.showSnackbar("Logs copiados!") }
                                }
                            ) {
                                Text("Copiar", fontSize = 12.sp)
                            }
                            TextButton(onClick = onClearLogs) {
                                Text("Limpar", fontSize = 12.sp, color = TextMuted)
                            }
                        }
                    }
                }
            }

            Spacer(Modifier.height(24.dp))
        }
    }

    if (showAppPickerDialog) {
        SplitTunnelAppPickerDialog(
            currentMode = config.splitTunnelMode,
            selectedPackages = config.selectedPackages,
            installedApps = installedApps,
            onDismiss = { showAppPickerDialog = false },
            onSave = { newMode, newPackages ->
                onConfigChange(
                    config.copy(
                        splitTunnelMode = newMode,
                        selectedPackages = newPackages
                    )
                )
                showAppPickerDialog = false
            }
        )
    }
}

@Composable
private fun SplitTunnelAppPickerDialog(
    currentMode: SplitTunnelMode,
    selectedPackages: Set<String>,
    installedApps: List<InstalledAppInfo>,
    onDismiss: () -> Unit,
    onSave: (SplitTunnelMode, Set<String>) -> Unit
) {
    var mode by remember { mutableStateOf(currentMode) }
    var selected by remember { mutableStateOf(selectedPackages) }
    var searchQuery by remember { mutableStateOf("") }

    val filteredApps = remember(installedApps, searchQuery, selected) {
        val q = searchQuery.trim().lowercase(Locale.ROOT)
        installedApps
            .filter { app ->
                q.isEmpty() ||
                    app.label.lowercase(Locale.ROOT).contains(q) ||
                    app.packageName.lowercase(Locale.ROOT).contains(q)
            }
            .sortedWith(
                compareByDescending<InstalledAppInfo> { it.packageName in selected }
                    .thenBy { it.isSystemApp }
                    .thenBy { it.label.lowercase(Locale.ROOT) }
            )
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = SlateCard,
        title = {
            Text(
                text = "Filtro por Aplicativo",
                color = TextPrimary,
                fontSize = 17.sp,
                fontWeight = FontWeight.Bold
            )
        },
        text = {
            Column(modifier = Modifier.fillMaxWidth()) {
                SplitTunnelMode.entries.forEach { entry ->
                    val isSelected = mode == entry
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .clickable { mode = entry }
                            .padding(vertical = 5.dp, horizontal = 4.dp),
                        verticalAlignment = Alignment.Top
                    ) {
                        Icon(
                            imageVector = if (isSelected) Icons.Rounded.CheckCircle else Icons.Rounded.RadioButtonUnchecked,
                            contentDescription = null,
                            tint = if (isSelected) EmeraldAccent else TextMuted,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.width(8.dp))
                        Column {
                            Text(entry.title, color = TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            Text(entry.subtitle, color = TextMuted, fontSize = 11.sp, lineHeight = 14.sp)
                        }
                    }
                }

                if (mode != SplitTunnelMode.ALL_APPS) {
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = searchQuery,
                        onValueChange = { searchQuery = it },
                        placeholder = { Text("Buscar app (ex: TikTok, Nubank...)", fontSize = 12.sp) },
                        leadingIcon = {
                            Icon(Icons.Rounded.Search, contentDescription = null, modifier = Modifier.size(18.dp))
                        },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(Modifier.height(8.dp))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "${selected.size} selecionado(s)",
                            color = CyanAccent,
                            fontSize = 11.sp
                        )
                        if (selected.isNotEmpty()) {
                            TextButton(onClick = { selected = emptySet() }) {
                                Text("Limpar seleção", fontSize = 11.sp, color = TextMuted)
                            }
                        }
                    }

                    LazyColumn(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(230.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(Color(0xFF070B14))
                            .padding(horizontal = 6.dp)
                    ) {
                        items(filteredApps, key = { it.packageName }) { app ->
                            val isChecked = app.packageName in selected
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable {
                                        selected = if (isChecked) {
                                            selected - app.packageName
                                        } else {
                                            selected + app.packageName
                                        }
                                    }
                                    .padding(vertical = 6.dp, horizontal = 4.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Checkbox(
                                    checked = isChecked,
                                    onCheckedChange = { checked ->
                                        selected = if (checked) {
                                            selected + app.packageName
                                        } else {
                                            selected - app.packageName
                                        }
                                    }
                                )
                                Spacer(Modifier.width(6.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = app.label,
                                        color = TextPrimary,
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.Medium,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        text = app.packageName,
                                        color = TextMuted,
                                        fontSize = 10.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onSave(mode, selected) },
                colors = ButtonDefaults.buttonColors(containerColor = EmeraldAccent)
            ) {
                Text("Salvar")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancelar")
            }
        }
    )
}

@Composable
private fun PowerConnectOrb(
    status: ConnectionStatus,
    accentColor: Color,
    onClick: () -> Unit
) {
    val infiniteTransition = rememberInfiniteTransition(label = "orbPulse")
    val pulseScale by infiniteTransition.animateFloat(
        initialValue = 1.0f,
        targetValue = when (status) {
            ConnectionStatus.CONNECTING -> 1.18f
            ConnectionStatus.CONNECTED -> 1.08f
            else -> 1.0f
        },
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1200, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "pulseScale"
    )

    Box(contentAlignment = Alignment.Center, modifier = Modifier.size(164.dp)) {
        Box(
            modifier = Modifier
                .size(148.dp)
                .scale(pulseScale)
                .clip(CircleShape)
                .background(
                    Brush.radialGradient(
                        colors = listOf(
                            accentColor.copy(alpha = 0.28f),
                            accentColor.copy(alpha = 0.03f)
                        )
                    )
                )
        )

        Surface(
            onClick = onClick,
            shape = CircleShape,
            color = SlateCard,
            border = BorderStroke(3.dp, accentColor),
            shadowElevation = 12.dp,
            modifier = Modifier.size(124.dp)
        ) {
            Column(
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally,
                modifier = Modifier.fillMaxSize()
            ) {
                Icon(
                    imageVector = Icons.Rounded.PowerSettingsNew,
                    contentDescription = "Ativar ou Desativar VPN Local",
                    tint = accentColor,
                    modifier = Modifier.size(42.dp)
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = when (status) {
                        ConnectionStatus.CONNECTED -> "PARAR"
                        ConnectionStatus.CONNECTING -> "CANCELAR"
                        ConnectionStatus.DISCONNECTED, ConnectionStatus.ERROR -> "CONECTAR"
                    },
                    color = TextPrimary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Bold
                )
            }
        }
    }
}

@Composable
private fun TelemetryMetricCard(
    modifier: Modifier = Modifier,
    icon: ImageVector,
    iconTint: Color,
    label: String,
    primaryValue: String,
    subValue: String
) {
    Card(
        modifier = modifier,
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = SlateCard),
        border = BorderStroke(1.dp, SlateCardBorder)
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = iconTint,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(Modifier.width(6.dp))
                Text(text = label, color = TextMuted, fontSize = 12.sp)
            }
            Spacer(Modifier.height(6.dp))
            Text(
                text = primaryValue,
                color = TextPrimary,
                fontSize = 15.sp,
                fontWeight = FontWeight.Bold,
                maxLines = 1
            )
            Text(
                text = subValue,
                color = TextMuted,
                fontSize = 11.sp,
                maxLines = 1
            )
        }
    }
}

@Composable
private fun SettingToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    enabled: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
            Text(text = title, color = TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Medium)
            Text(text = subtitle, color = TextMuted, fontSize = 11.sp)
        }
        Switch(
            checked = checked,
            enabled = enabled,
            onCheckedChange = onCheckedChange
        )
    }
}

private fun formatBytes(bytes: Long): String {
    if (bytes < 1024L) return "$bytes B"
    val kb = bytes / 1024.0
    if (kb < 1024.0) return String.format(Locale.US, "%.1f KB", kb)
    val mb = kb / 1024.0
    if (mb < 1024.0) return String.format(Locale.US, "%.2f MB", mb)
    val gb = mb / 1024.0
    return String.format(Locale.US, "%.2f GB", gb)
}

private fun formatDuration(totalSeconds: Long): String {
    val hours = totalSeconds / 3600
    val minutes = (totalSeconds % 3600) / 60
    val seconds = totalSeconds % 60
    return String.format(Locale.US, "%02d:%02d:%02d", hours, minutes, seconds)
}
