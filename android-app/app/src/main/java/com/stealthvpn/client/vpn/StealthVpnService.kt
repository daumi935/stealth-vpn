package com.stealthvpn.client.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.content.BroadcastReceiver
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.stealthvpn.client.MainActivity
import com.stealthvpn.client.R
import com.stealthvpn.client.data.ConfigRepository
import com.stealthvpn.client.model.BypassMode
import com.stealthvpn.client.model.ConnectionStatus
import com.stealthvpn.client.model.ServerlessConfig
import com.stealthvpn.client.model.SplitTunnelMode
import com.stealthvpn.client.model.VpnTelemetryState
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ConcurrentLinkedDeque
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Serviço VPN 100% Local (Sem Servidor) — v3.0:
 *
 * - Mantém intacto o núcleo v2.1 (bind(null) antes de protect(), TUN Layer-3 completo, QUIC->TCP,
 *   blindagem IPv6, TunTcpEngine e AntiDpiEngine Multi-Split TLS);
 * - Adiciona Split Tunneling por Aplicativo (Todos, Ignorar Bancos/Selecionados, ou Apenas TikTok/Selecionados);
 * - Adiciona Bypass de Rede Local (LAN 192.168.x.x / Chromecast / Impressoras Wi-Fi);
 * - Calcula velocidade ao vivo de Download e Upload (KB/s e MB/s) na tela e na notificação;
 * - Registra os últimos domínios SNI desbloqueados para inspeção visual rápida.
 */
class StealthVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @OptIn(ExperimentalCoroutinesApi::class)
    private val dnsWorkersDispatcher = Dispatchers.IO.limitedParallelism(32)

    private var activeSessionJob: Job? = null
    private val running = AtomicBoolean(false)

    @Volatile
    private var activeTunPfd: ParcelFileDescriptor? = null
    @Volatile
    private var activeTcpEngine: TunTcpEngine? = null
    @Volatile
    private var activeUdpRelay: TunUdpRelay? = null
    @Volatile
    private var activeDohResolver: DohResolver? = null
    @Volatile
    private var selfExcludedFromVpn: Boolean = false

    private val dnsQueriesCounter = AtomicLong(0L)
    private val dnsCacheHitsCounter = AtomicLong(0L)
    private val dpiFragmentedCounter = AtomicLong(0L)
    private val quicBlockedCounter = AtomicLong(0L)
    private val bytesInCounter = AtomicLong(0L)
    private val bytesOutCounter = AtomicLong(0L)
    private val recentUnlockedDomains = ConcurrentLinkedDeque<String>()

    @Volatile
    private var screenOn: Boolean = true
    @Volatile
    private var lastNetwork: Network? = null
    private var netChangeJob: Job? = null
    @Volatile
    private var engineStartedAtMs: Long = 0L
    private var netCallback: ConnectivityManager.NetworkCallback? = null

    private val screenReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            screenOn = intent?.action != Intent.ACTION_SCREEN_OFF
        }
    }

    private fun registerNetworkWatchers() {
        runCatching {
            registerReceiver(screenReceiver, IntentFilter().apply {
                addAction(Intent.ACTION_SCREEN_ON)
                addAction(Intent.ACTION_SCREEN_OFF)
            })
        }
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        // Só redes FÍSICAS (Wi-Fi/4G). Nunca a própria VPN — senão o motor reinicia em loop.
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val caps = cm.getNetworkCapabilities(network)
                if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
                val prev = lastNetwork
                lastNetwork = network
                runCatching { setUnderlyingNetworks(arrayOf(network)) }
                val engineAgeMs = System.currentTimeMillis() - engineStartedAtMs
                if (prev != null && prev != network && running.get() && engineAgeMs > 5000L) {
                    appendLog("Rede física mudou; reconectando motor...")
                    netChangeJob?.cancel()
                    netChangeJob = serviceScope.launch {
                        delay(1500L)
                        if (running.get()) {
                            startLocalEngine(ConfigRepository(applicationContext).loadConfig())
                        }
                    }
                }
            }

            override fun onLost(network: Network) {
                if (network == lastNetwork) {
                    runCatching { setUnderlyingNetworks(null) }
                }
            }
        }
        netCallback = cb
        runCatching { cm.requestNetwork(request, cb) }
    }

    private fun unregisterNetworkWatchers() {
        runCatching { unregisterReceiver(screenReceiver) }
        netCallback?.let { c ->
            runCatching { (getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager).unregisterNetworkCallback(c) }
        }
        netCallback = null
    }

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
        registerNetworkWatchers()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val repo = ConfigRepository(applicationContext)
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                repo.setLastDesiredActive(false)
                stopLocalVpn("Proteção local desativada")
                return START_NOT_STICKY
            }

            ACTION_SELF_TEST -> {
                runConnectivitySelfTest()
                return START_STICKY
            }

            ACTION_CONNECT, null -> {
                repo.setLastDesiredActive(true)
                val config = repo.loadConfig()
                startForegroundWithNotification("Ativando motor local (${config.dohProvider.displayName})...")
                startLocalEngine(config)
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        ConfigRepository(applicationContext).setLastDesiredActive(false)
        appendLog("Permissão de VPN revogada pelo Android.")
        stopLocalVpn("Desativado pelo sistema")
        super.onRevoke()
    }

    override fun onDestroy() {
        unregisterNetworkWatchers()
        running.set(false)
        teardownResources()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun startLocalEngine(config: ServerlessConfig) {
        engineStartedAtMs = System.currentTimeMillis()
        activeSessionJob?.cancel()
        teardownResources()

        running.set(true)
        dnsQueriesCounter.set(0L)
        dnsCacheHitsCounter.set(0L)
        dpiFragmentedCounter.set(0L)
        quicBlockedCounter.set(0L)
        bytesInCounter.set(0L)
        bytesOutCounter.set(0L)
        recentUnlockedDomains.clear()

        _telemetry.update {
            it.copy(
                status = ConnectionStatus.CONNECTING,
                statusDetail = "Iniciando motor Layer-3 Anti-DPI 100% no celular...",
                activeEngineLabel = config.mode.title,
                activeDohProviderName = config.dohProvider.displayName,
                activeTcpSessions = 0,
                quicBlockedCount = 0L,
                dohLatencyMs = null,
                dnsQueriesResolved = 0L,
                dnsCacheHits = 0L,
                dpiConnectionsFragmented = 0L,
                bytesIn = 0L,
                bytesOut = 0L,
                downloadSpeedBps = 0L,
                uploadSpeedBps = 0L,
                recentDomains = emptyList(),
                connectedSinceEpochMs = null
            )
        }

        activeSessionJob = serviceScope.launch {
            try {
                val (pfd, selfExcluded) = buildLocalTunInterface(config)
                if (pfd == null) {
                    throw IllegalStateException("Falha ao criar interface TUN local (autorize a VPN)")
                }
                activeTunPfd = pfd
                selfExcludedFromVpn = selfExcluded

                val doh = DohResolver(
                    config = config,
                    protectSocket = { sock -> safeProtectSocket(sock) },
                    onLog = { msg -> appendLog(msg) }
                )
                activeDohResolver = doh

                val tunIn = FileInputStream(pfd.fileDescriptor)
                val tunOut = FileOutputStream(pfd.fileDescriptor)
                val tunWriteLock = Any()

                val safeWriteToTun: (ByteArray) -> Unit = { packet ->
                    if (running.get()) {
                        synchronized(tunWriteLock) {
                            if (running.get()) {
                                runCatching { tunOut.write(packet) }
                            }
                        }
                    }
                }

                var tcpEngine: TunTcpEngine? = null
                var udpRelay: TunUdpRelay? = null

                if (config.mode == BypassMode.FULL_TUN_ANTIDPI) {
                    tcpEngine = TunTcpEngine(
                        config = config,
                        protectSocket = { sock -> safeProtectSocket(sock) },
                        writeToTun = safeWriteToTun,
                        onFragmentedConnection = { sni ->
                            dpiFragmentedCounter.incrementAndGet()
                            recordRecentDomain(sni)
                        },
                        onBytesIn = { n -> bytesInCounter.addAndGet(n) },
                        onBytesOut = { n -> bytesOutCounter.addAndGet(n) },
                        onLog = { msg -> appendLog(msg) }
                    )
                    activeTcpEngine = tcpEngine

                    udpRelay = TunUdpRelay(
                        protectDatagramSocket = { ds -> safeProtectDatagramSocket(ds) },
                        writeToTun = safeWriteToTun,
                        onBytesIn = { n -> bytesInCounter.addAndGet(n) },
                        onBytesOut = { n -> bytesOutCounter.addAndGet(n) }
                    )
                    activeUdpRelay = udpRelay
                }

                val startedAt = System.currentTimeMillis()
                val appScopeText = when (config.splitTunnelMode) {
                    SplitTunnelMode.ALL_APPS -> "Todos os apps"
                    SplitTunnelMode.EXCLUDE_SELECTED -> "Exceto ${config.selectedPackages.size} app(s)"
                    SplitTunnelMode.ONLY_SELECTED -> "Apenas ${config.selectedPackages.size} app(s)"
                }
                val engineDesc = if (config.mode == BypassMode.FULL_TUN_ANTIDPI) {
                    "Anti-DPI (${config.dpiStrategy.name}) + DoH"
                } else {
                    "DNS Blindado (${config.dohProvider.displayName})"
                }

                _telemetry.update {
                    it.copy(
                        status = ConnectionStatus.CONNECTED,
                        statusDetail = "Ativo 100% no celular • $appScopeText",
                        activeEngineLabel = engineDesc,
                        connectedSinceEpochMs = startedAt
                    )
                }
                updateNotification("Ativo • $appScopeText • ${config.dohProvider.displayName}")
                appendLog("Motor v3.0 ativo: $engineDesc ($appScopeText, LAN Bypass=${config.bypassLocalLan})")

                // Sonda inicial DoH Keep-Alive
                launch {
                    runCatching {
                        val probe = DnsWireCodec.buildQuery("www.tiktok.com", DnsWireCodec.TYPE_A)
                        val res = doh.resolveWireQuery(probe, suppressAaaa = false)
                        _telemetry.update {
                            it.copy(
                                dohLatencyMs = res.latencyMs,
                                activeDohProviderName = res.providerUsed
                            )
                        }
                        appendLog("DoH Keep-Alive conectado via ${res.providerUsed} (${res.latencyMs} ms)")
                    }.onFailure { err ->
                        appendLog("Aviso na sonda DoH inicial: ${err.message}")
                    }
                }

                // Loop de telemetria + Velocímetro ao vivo (1 Hz para velocidade exata em B/s)
                val metricsJob = launch {
                    var prevIn = bytesInCounter.get()
                    var prevOut = bytesOutCounter.get()
                    var prevTimeMs = System.currentTimeMillis()
                    var tick = 0

                    while (isActive && running.get()) {
                        delay(if (screenOn) 1000L else 5000L)
                        val nowMs = System.currentTimeMillis()
                        val elapsedMs = (nowMs - prevTimeMs).coerceAtLeast(1L)
                        val curIn = bytesInCounter.get()
                        val curOut = bytesOutCounter.get()

                        val dlBps = (((curIn - prevIn).coerceAtLeast(0L)) * 1000L) / elapsedMs
                        val ulBps = (((curOut - prevOut).coerceAtLeast(0L)) * 1000L) / elapsedMs

                        prevIn = curIn
                        prevOut = curOut
                        prevTimeMs = nowMs

                        _telemetry.update {
                            it.copy(
                                activeTcpSessions = tcpEngine?.activeSessionCount ?: 0,
                                quicBlockedCount = quicBlockedCounter.get(),
                                dnsQueriesResolved = dnsQueriesCounter.get(),
                                dnsCacheHits = dnsCacheHitsCounter.get(),
                                dpiConnectionsFragmented = dpiFragmentedCounter.get(),
                                bytesIn = curIn,
                                bytesOut = curOut,
                                downloadSpeedBps = dlBps,
                                uploadSpeedBps = ulBps,
                                recentDomains = recentUnlockedDomains.toList()
                            )
                        }

                        // Atualiza a notificação discreta a cada 3s com velocidade em tempo real
                        tick++
                        if (screenOn && tick % 3 == 0 && running.get()) {
                            updateNotification(
                                "↓ ${formatRate(dlBps)} • ↑ ${formatRate(ulBps)} • SNI: ${dpiFragmentedCounter.get()} • DNS: ${dnsQueriesCounter.get()}"
                            )
                        }
                    }
                }

                runTunDispatchLoop(
                    config = config,
                    tunIn = tunIn,
                    doh = doh,
                    tcpEngine = tcpEngine,
                    udpRelay = udpRelay,
                    writeToTun = safeWriteToTun
                )

                metricsJob.cancel()
            } catch (e: Exception) {
                if (running.get()) {
                    val msg = e.message ?: "Erro ao iniciar VPN local"
                    appendLog("Erro: $msg")
                    _telemetry.update {
                        it.copy(status = ConnectionStatus.ERROR, statusDetail = msg)
                    }
                    stopForegroundCompat()
                    stopSelf()
                }
            }
        }
    }

    private fun recordRecentDomain(domain: String?) {
        val clean = domain?.trim()?.lowercase(Locale.ROOT)?.takeIf { it.isNotEmpty() } ?: return
        if (recentUnlockedDomains.peekFirst() == clean) return
        recentUnlockedDomains.remove(clean)
        recentUnlockedDomains.addFirst(clean)
        while (recentUnlockedDomains.size > 12) {
            recentUnlockedDomains.pollLast()
        }
    }

    private fun runTunDispatchLoop(
        config: ServerlessConfig,
        tunIn: FileInputStream,
        doh: DohResolver,
        tcpEngine: TunTcpEngine?,
        udpRelay: TunUdpRelay?,
        writeToTun: (ByteArray) -> Unit
    ) {
        val readBuf = ByteArray(2048)
        val suppressAaaa = config.mode == BypassMode.FULL_TUN_ANTIDPI && config.forceIpv4OverTunnel

        try {
            while (running.get()) {
                val readLen = tunIn.read(readBuf)
                if (readLen < 0) break
                if (readLen < 20) continue

                when (PacketCodec.ipVersion(readBuf, readLen)) {
                    4 -> {
                        when (PacketCodec.ipv4Protocol(readBuf, readLen)) {
                            PacketCodec.PROTO_TCP -> {
                                if (tcpEngine != null) {
                                    val tcpPkt = PacketCodec.parseIpv4Tcp(readBuf, readLen)
                                    if (tcpPkt != null) {
                                        tcpEngine.handlePacket(tcpPkt)
                                    }
                                }
                            }

                            PacketCodec.PROTO_UDP -> {
                                val udpPkt = PacketCodec.parseIpv4Udp(readBuf, readLen) ?: continue
                                when {
                                    udpPkt.dstPort == 53 -> {
                                        dispatchDnsQuery(udpPkt, doh, suppressAaaa, writeToTun)
                                    }

                                    udpPkt.dstPort == 443 &&
                                        config.mode == BypassMode.FULL_TUN_ANTIDPI &&
                                        config.blockQuicUdp443 -> {
                                        quicBlockedCounter.incrementAndGet()
                                        PacketCodec.buildIpv4IcmpPortUnreachable(readBuf, readLen)?.let { icmp ->
                                            writeToTun(icmp)
                                        }
                                    }

                                    else -> {
                                        udpRelay?.forwardIpv4Udp(udpPkt)
                                    }
                                }
                            }
                        }
                    }

                    6 -> {
                        val udp6 = PacketCodec.parseIpv6Udp(readBuf, readLen)
                        if (udp6 != null && udp6.dstPort == 53) {
                            dispatchDnsQuery(udp6, doh, suppressAaaa, writeToTun)
                        } else if (config.mode == BypassMode.FULL_TUN_ANTIDPI) {
                            PacketCodec.buildIpv6IcmpUnreachable(readBuf, readLen)?.let { icmp6 ->
                                writeToTun(icmp6)
                            }
                        }
                    }
                }
            }
        } catch (_: Exception) {
        }
    }

    private fun dispatchDnsQuery(
        udpPkt: PacketCodec.UdpPacket,
        doh: DohResolver,
        suppressAaaa: Boolean,
        writeToTun: (ByteArray) -> Unit
    ) {
        bytesOutCounter.addAndGet(udpPkt.payload.size.toLong())

        serviceScope.launch(dnsWorkersDispatcher) {
            try {
                val res = doh.resolveWireQuery(udpPkt.payload, suppressAaaa = suppressAaaa)
                dnsQueriesCounter.incrementAndGet()
                if (res.fromCache) {
                    dnsCacheHitsCounter.incrementAndGet()
                } else {
                    _telemetry.update {
                        it.copy(
                            dohLatencyMs = res.latencyMs,
                            activeDohProviderName = res.providerUsed
                        )
                    }
                }

                val reply = if (udpPkt.isIpv6) {
                    PacketCodec.buildIpv6Udp(
                        srcIp = udpPkt.dstIp,
                        dstIp = udpPkt.srcIp,
                        srcPort = udpPkt.dstPort,
                        dstPort = udpPkt.srcPort,
                        payload = res.responseWire
                    )
                } else {
                    PacketCodec.buildIpv4Udp(
                        srcIp = udpPkt.dstIp,
                        dstIp = udpPkt.srcIp,
                        srcPort = udpPkt.dstPort,
                        dstPort = udpPkt.srcPort,
                        payload = res.responseWire,
                        truncateAsDnsIfOversize = true
                    )
                }
                writeToTun(reply)
                bytesInCounter.addAndGet(reply.size.toLong())
            } catch (e: Exception) {
                appendLog("Falha DoH: ${e.message}")
            }
        }
    }

    private fun safeProtectSocket(sock: Socket): Boolean {
        if (!sock.isBound) {
            runCatching { sock.bind(null) }
        }
        val protectedOk = runCatching { protect(sock) }.getOrDefault(false)
        return protectedOk || selfExcludedFromVpn
    }

    private fun safeProtectDatagramSocket(ds: DatagramSocket): Boolean {
        val protectedOk = runCatching { protect(ds) }.getOrDefault(false)
        return protectedOk || selfExcludedFromVpn
    }

    private fun buildLocalTunInterface(config: ServerlessConfig): Pair<ParcelFileDescriptor?, Boolean> {
        val builder = Builder()
            .setSession("StealthVPN Local (${config.dohProvider.displayName})")
            .setMtu(1400)
            .setBlocking(true)
            .addAddress(VIRTUAL_TUN_CLIENT_IPV4, 30)
            .addDnsServer(VIRTUAL_TUN_DNS_IPV4)

        if (config.mode == BypassMode.FULL_TUN_ANTIDPI) {
            if (config.bypassLocalLan) {
                applyIpv4RoutesWithLanBypass(builder)
            } else {
                builder.addRoute("0.0.0.0", 0)
            }

            if (config.forceIpv4OverTunnel) {
                runCatching {
                    builder.addAddress(VIRTUAL_TUN_CLIENT_IPV6, 126)
                    builder.addDnsServer(VIRTUAL_TUN_DNS_IPV6)
                    builder.addRoute("::", 0)
                }
            }
        } else {
            builder.addRoute(VIRTUAL_TUN_DNS_IPV4, 32)
            runCatching {
                builder.addAddress(VIRTUAL_TUN_CLIENT_IPV6, 126)
                builder.addDnsServer(VIRTUAL_TUN_DNS_IPV6)
                builder.addRoute(VIRTUAL_TUN_DNS_IPV6, 128)
            }
        }

        // Configura Split Tunneling por Aplicativo garantindo SEMPRE que o próprio StealthVPN fique fora do TUN
        val selfExcluded = applyPerAppRouting(builder, config)

        val configureIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        builder.setConfigureIntent(configureIntent)

        return builder.establish() to selfExcluded
    }

    /**
     * Roteia todo o tráfego da internet pelo TUN, mas deixa a rede local doméstica (192.168.0.0/16,
     * 169.254.0.0/16 e Multicast/Chromecast 224.0.0.0/4) sair diretamente pelo Wi-Fi.
     */
    private fun applyIpv4RoutesWithLanBypass(builder: Builder) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            builder.addRoute("0.0.0.0", 0)
            runCatching {
                builder.excludeRoute(IpPrefix(InetAddress.getByName("192.168.0.0"), 16))
                builder.excludeRoute(IpPrefix(InetAddress.getByName("169.254.0.0"), 16))
                builder.excludeRoute(IpPrefix(InetAddress.getByName("224.0.0.0"), 3))
            }
        } else {
            // Android 8..12: sub-redes exatas cobrindo todo o unicast IPv4 (0.0.0.0..223.255.255.255)
            // exceto 192.168.0.0/16 (mantendo 10.215.173.2 dentro do TUN).
            val routesWithout192Lan = listOf(
                "0.0.0.0" to 1,
                "128.0.0.0" to 2,
                "192.0.0.0" to 9,
                "192.128.0.0" to 11,
                "192.160.0.0" to 13,
                "192.169.0.0" to 16,
                "192.170.0.0" to 15,
                "192.172.0.0" to 14,
                "192.176.0.0" to 12,
                "192.192.0.0" to 10,
                "193.0.0.0" to 8,
                "194.0.0.0" to 7,
                "196.0.0.0" to 6,
                "200.0.0.0" to 5,
                "208.0.0.0" to 4
            )
            for ((net, prefix) in routesWithout192Lan) {
                builder.addRoute(net, prefix)
            }
        }
    }

    private fun applyPerAppRouting(builder: Builder, config: ServerlessConfig): Boolean {
        val selected = config.selectedPackages.filter { it.isNotBlank() && it != packageName }

        if (config.splitTunnelMode == SplitTunnelMode.ONLY_SELECTED && selected.isNotEmpty()) {
            // Modo Whitelist: apenas os apps marcados entram no túnel (o próprio StealthVPN NÃO é incluído,
            // logo fica automaticamente excluído do túnel no nível do kernel!).
            var addedCount = 0
            for (pkg in selected) {
                if (runCatching { builder.addAllowedApplication(pkg) }.isSuccess) {
                    addedCount++
                }
            }
            if (addedCount > 0) {
                return true
            }
        }

        // Modo Padrão (ALL_APPS) ou Blacklist (EXCLUDE_SELECTED):
        // Exclui sempre o próprio StealthVPN + eventuais apps ignorados (ex.: apps de banco)
        val selfExcluded = runCatching {
            builder.addDisallowedApplication(packageName)
            true
        }.getOrDefault(false)

        if (config.splitTunnelMode == SplitTunnelMode.EXCLUDE_SELECTED) {
            for (pkg in selected) {
                runCatching { builder.addDisallowedApplication(pkg) }
            }
        }

        return selfExcluded
    }

    private fun runConnectivitySelfTest() {
        val doh = activeDohResolver
        val config = ConfigRepository(applicationContext).loadConfig()
        if (doh == null || !running.get()) {
            appendLog("Conecte a proteção primeiro para testar os apps.")
            return
        }

        serviceScope.launch {
            val targets = listOf("www.tiktok.com", "www.instagram.com", "www.youtube.com")
            var okCount = 0
            for (host in targets) {
                appendLog("Testando $host via DoH Keep-Alive + ${config.dpiStrategy.name}...")
                val started = System.currentTimeMillis()
                runCatching {
                    val addrs = doh.resolveHostAddresses(host)
                    val targetIp = addrs.first()
                    val rawSock = Socket()
                    try {
                        safeProtectSocket(rawSock)
                        rawSock.tcpNoDelay = true
                        rawSock.soTimeout = 6_000
                        rawSock.connect(InetSocketAddress(targetIp, 443), 5_000)

                        val wrapped = AntiDpiSocketWrapper(rawSock, config.dpiStrategy)
                        val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(
                            wrapped,
                            host,
                            443,
                            true
                        ) as SSLSocket
                        val params = ssl.sslParameters
                        params.serverNames = listOf(SNIHostName(host))
                        ssl.sslParameters = params
                        ssl.startHandshake()
                        val proto = ssl.session.protocol
                        ssl.close()

                        val ms = System.currentTimeMillis() - started
                        okCount++
                        dpiFragmentedCounter.incrementAndGet()
                        recordRecentDomain(host)
                        appendLog("✓ $host LIBERADO (${targetIp.hostAddress}, $proto, ${ms}ms)")
                    } finally {
                        runCatching { rawSock.close() }
                    }
                }.onFailure { err ->
                    appendLog("✗ $host falhou: ${err.message}")
                }
            }

            val summary = when (okCount) {
                targets.size -> "Teste 3/3 OK ✓ TikTok, Instagram e YouTube liberados!"
                in 1 until targets.size -> "Teste parcial ($okCount/${targets.size}) — veja detalhes nos Logs"
                else -> "Falha no autoteste — tente trocar a Estratégia Anti-DPI"
            }
            _telemetry.update { it.copy(statusDetail = summary) }
        }
    }

    private fun stopLocalVpn(reason: String) {
        running.set(false)
        activeSessionJob?.cancel()
        teardownResources()
        appendLog(reason)
        _telemetry.update {
            it.copy(
                status = ConnectionStatus.DISCONNECTED,
                statusDetail = reason,
                activeEngineLabel = "Desativado",
                activeDohProviderName = "—",
                activeTcpSessions = 0,
                dohLatencyMs = null,
                downloadSpeedBps = 0L,
                uploadSpeedBps = 0L,
                connectedSinceEpochMs = null
            )
        }
        stopForegroundCompat()
        stopSelf()
    }

    private fun teardownResources() {
        runCatching { activeTcpEngine?.close() }
        activeTcpEngine = null

        runCatching { activeUdpRelay?.close() }
        activeUdpRelay = null

        runCatching { activeDohResolver?.close() }
        activeDohResolver = null

        runCatching { activeTunPfd?.close() }
        activeTunPfd = null
    }

    private fun startForegroundWithNotification(text: String) {
        val notification = buildNotification(text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun updateNotification(text: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIFICATION_ID, buildNotification(text))
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            1,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val disconnectIntent = PendingIntent.getService(
            this,
            2,
            Intent(this, StealthVpnService::class.java).apply { action = ACTION_DISCONNECT },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val disconnectAction = Notification.Action.Builder(
            null,
            getString(R.string.vpn_disconnect_action),
            disconnectIntent
        ).build()

        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_vpn_shield)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(disconnectAction)
            .build()
    }

    private fun ensureNotificationChannel() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.vpn_notification_channel),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Proteção local Layer-3 DoH + Anti-DPI sem servidor"
            setShowBadge(false)
        }
        nm.createNotificationChannel(channel)
    }

    private fun stopForegroundCompat() {
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    private fun formatRate(bps: Long): String {
        if (bps < 1024L) return "$bps B/s"
        val kb = bps / 1024.0
        if (kb < 1024.0) return String.format(Locale.US, "%.0f KB/s", kb)
        return String.format(Locale.US, "%.1f MB/s", kb / 1024.0)
    }

    companion object {
        const val ACTION_CONNECT = "com.stealthvpn.client.action.CONNECT"
        const val ACTION_DISCONNECT = "com.stealthvpn.client.action.DISCONNECT"
        const val ACTION_SELF_TEST = "com.stealthvpn.client.action.SELF_TEST"

        private const val VIRTUAL_TUN_CLIENT_IPV4 = "10.215.173.1"
        private const val VIRTUAL_TUN_DNS_IPV4 = "10.215.173.2"
        private const val VIRTUAL_TUN_CLIENT_IPV6 = "fd00:215:173::1"
        private const val VIRTUAL_TUN_DNS_IPV6 = "fd00:215:173::2"

        private const val CHANNEL_ID = "stealthvpn_local_channel"
        private const val NOTIFICATION_ID = 44302
        private const val MAX_LOG_LINES = 140

        private val _telemetry = MutableStateFlow(VpnTelemetryState())
        val telemetry: StateFlow<VpnTelemetryState> = _telemetry.asStateFlow()

        fun appendLog(message: String) {
            val ts = SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date())
            _telemetry.update { state ->
                state.copy(logs = (state.logs + "[$ts] $message").takeLast(MAX_LOG_LINES))
            }
        }

        fun clearLogs() {
            _telemetry.update { it.copy(logs = emptyList()) }
        }
    }
}
