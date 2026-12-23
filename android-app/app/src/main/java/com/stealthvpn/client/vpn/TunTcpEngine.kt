package com.stealthvpn.client.vpn

import com.stealthvpn.client.model.ServerlessConfig
import java.io.Closeable
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ThreadLocalRandom
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Motor TCP Layer-3 em espaço de usuário sobre a interface TUN do Android.
 *
 * Intercepta 100% das conexões TCP de TODOS os apps do celular (TikTok/TTNet, Instagram, YouTube,
 * WhatsApp, Chrome, jogos — mesmo apps que ignoram proxy HTTP!), conecta via socket protegido
 * (VpnService.protect) e aplica fragmentação Anti-DPI TLS/SNI no primeiro pacote de cada sessão.
 */
class TunTcpEngine(
    private val config: ServerlessConfig,
    private val protectSocket: (Socket) -> Boolean,
    private val writeToTun: (ByteArray) -> Unit,
    private val onFragmentedConnection: (String?) -> Unit,
    private val onBytesIn: (Long) -> Unit,
    private val onBytesOut: (Long) -> Unit,
    private val onLog: (String) -> Unit
) : Closeable {

    data class SessionKey(
        val srcIp: Int,
        val srcPort: Int,
        val dstIp: Int,
        val dstPort: Int
    )

    private val running = AtomicBoolean(true)
    private val sessions = ConcurrentHashMap<SessionKey, TcpSession>()
    private val workerPool = Executors.newCachedThreadPool { r ->
        Thread(r, "StealthVPN-TCP").apply { isDaemon = true }
    }
    private val reaper: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "StealthVPN-TCP-Reaper").apply { isDaemon = true }
    }

    init {
        reaper.scheduleAtFixedRate(::reapIdleSessions, 15, 15, TimeUnit.SECONDS)
    }

    val activeSessionCount: Int
        get() = sessions.size

    fun handlePacket(pkt: PacketCodec.TcpPacket) {
        if (!running.get()) return

        val key = SessionKey(pkt.srcIpInt, pkt.srcPort, pkt.dstIpInt, pkt.dstPort)
        val isSyn = (pkt.flags and PacketCodec.TCP_SYN) != 0
        val isAck = (pkt.flags and PacketCodec.TCP_ACK) != 0
        val isRst = (pkt.flags and PacketCodec.TCP_RST) != 0

        if (isSyn && !isAck) {
            // Nova conexão TCP iniciada por um app (ex.: TikTok conectando em :443)
            val existing = sessions[key]
            if (existing != null) {
                if (existing.clientIsn == pkt.seq && existing.isConnectingOrOpen()) {
                    // Retransmissão normal de SYN enquanto conectamos ao servidor remoto
                    return
                }
                existing.closeSilently()
                sessions.remove(key, existing)
            }

            if (sessions.size >= MAX_CONCURRENT_SESSIONS) {
                sendRst(pkt)
                return
            }

            val session = TcpSession(key, pkt)
            sessions[key] = session
            session.startConnect()
            return
        }

        val session = sessions[key]
        if (session == null) {
            if (!isRst) {
                sendRst(pkt)
            }
            return
        }

        session.onClientPacket(pkt)
    }

    private fun sendRst(pkt: PacketCodec.TcpPacket) {
        val ackNum = if ((pkt.flags and PacketCodec.TCP_SYN) != 0) {
            (pkt.seq + 1L) and 0xFFFFFFFFL
        } else {
            (pkt.seq + pkt.payload.size.toLong()) and 0xFFFFFFFFL
        }
        val rst = PacketCodec.buildIpv4Tcp(
            srcIp = pkt.dstIp,
            dstIp = pkt.srcIp,
            srcPort = pkt.dstPort,
            dstPort = pkt.srcPort,
            seq = pkt.ack,
            ack = ackNum,
            flags = PacketCodec.TCP_RST or PacketCodec.TCP_ACK,
            window = 0
        )
        writeToTun(rst)
    }

    private fun reapIdleSessions() {
        val now = System.currentTimeMillis()
        for ((key, session) in sessions) {
            if (session.isExpired(now)) {
                session.closeSilently()
                sessions.remove(key, session)
            }
        }
    }

    override fun close() {
        running.set(false)
        reaper.shutdownNow()
        for ((key, session) in sessions) {
            session.closeSilently()
            sessions.remove(key, session)
        }
        workerPool.shutdownNow()
    }

    private inner class TcpSession(
        val key: SessionKey,
        synPacket: PacketCodec.TcpPacket
    ) {
        val clientIp: ByteArray = synPacket.srcIp
        val serverIp: ByteArray = synPacket.dstIp
        val clientPort: Int = synPacket.srcPort
        val serverPort: Int = synPacket.dstPort
        val clientIsn: Long = synPacket.seq

        private val stateLock = Any()
        private val windowWaitLock = Object()

        @Volatile
        private var closed = false
        @Volatile
        private var established = false
        @Volatile
        private var remoteFinSent = false
        @Volatile
        private var clientFinReceived = false
        @Volatile
        private var lastActivityMs = System.currentTimeMillis()

        // Números de sequência TCP (32-bit unsigned mantidos em Long)
        private var mySeq: Long = ThreadLocalRandom.current().nextLong(100_000L, 0x7FFFFFFFL)
        private var myAckedByClient: Long = mySeq
        private var theirNextSeq: Long = (synPacket.seq + 1L) and 0xFFFFFFFFL
        private var clientWindow: Int = synPacket.window.coerceAtLeast(16_384)

        @Volatile
        private var remoteSocket: Socket? = null

        private val uplinkQueue = LinkedBlockingQueue<ByteArray>(UPLINK_QUEUE_CAPACITY)
        private val firstPayloadPending = AtomicBoolean(true)

        fun isConnectingOrOpen(): Boolean = !closed

        fun isExpired(now: Long): Boolean {
            val idleMs = now - lastActivityMs
            if (remoteFinSent && clientFinReceived && idleMs > 5_000L) return true
            if ((remoteFinSent || clientFinReceived) && idleMs > 25_000L) return true
            return idleMs > 120_000L
        }

        fun startConnect() {
            workerPool.execute {
                val sock = Socket()
                try {
                    if (!protectSocket(sock)) {
                        throw IOException("VpnService.protect() retornou false")
                    }
                    sock.tcpNoDelay = true
                    sock.keepAlive = true
                    runCatching {
                        sock.receiveBufferSize = 128 * 1024
                        sock.sendBufferSize = 128 * 1024
                    }
                    val destAddr = InetAddress.getByAddress(serverIp)
                    sock.connect(InetSocketAddress(destAddr, serverPort), 8_000)

                    if (closed || !running.get()) {
                        runCatching { sock.close() }
                        return@execute
                    }

                    remoteSocket = sock
                    established = true
                    lastActivityMs = System.currentTimeMillis()

                    // Envia SYN+ACK com MSS=1360 e SEM WSCALE (mantém janela exata de 16 bits sem drift)
                    val synAck = synchronized(stateLock) {
                        val seqToUse = mySeq
                        mySeq = (mySeq + 1L) and 0xFFFFFFFFL
                        PacketCodec.buildIpv4Tcp(
                            srcIp = serverIp,
                            dstIp = clientIp,
                            srcPort = serverPort,
                            dstPort = clientPort,
                            seq = seqToUse,
                            ack = theirNextSeq,
                            flags = PacketCodec.TCP_SYN or PacketCodec.TCP_ACK,
                            window = RECEIVE_WINDOW,
                            mssOption = TCP_MSS
                        )
                    }
                    writeToTun(synAck)

                    // Inicia thread dedicada de Uplink (não bloqueia a leitura do TUN!)
                    workerPool.execute { runUplinkLoop(sock) }
                    // Usa a thread atual para o Downlink (Remote -> TUN)
                    runDownlinkLoop(sock)
                } catch (_: Exception) {
                    if (!closed && running.get()) {
                        sendResetToClient()
                    }
                    cleanupAndRemove()
                }
            }
        }

        fun onClientPacket(pkt: PacketCodec.TcpPacket) {
            lastActivityMs = System.currentTimeMillis()
            if (closed) return

            val flags = pkt.flags
            if ((flags and PacketCodec.TCP_RST) != 0) {
                cleanupAndRemove()
                return
            }

            if ((flags and PacketCodec.TCP_ACK) != 0) {
                var wakeDownlink = false
                synchronized(stateLock) {
                    if (PacketCodec.tcpSeqDiff(pkt.ack, myAckedByClient) > 0 &&
                        PacketCodec.tcpSeqDiff(pkt.ack, mySeq) <= 0
                    ) {
                        myAckedByClient = pkt.ack
                        wakeDownlink = true
                    }
                    if (pkt.window != clientWindow) {
                        clientWindow = pkt.window
                        wakeDownlink = true
                    }
                }
                if (wakeDownlink) {
                    synchronized(windowWaitLock) {
                        windowWaitLock.notifyAll()
                    }
                }
            }

            var needAck = false
            var dataToEnqueue: ByteArray? = null

            if (pkt.payload.isNotEmpty()) {
                synchronized(stateLock) {
                    val diff = PacketCodec.tcpSeqDiff(pkt.seq, theirNextSeq)
                    when {
                        diff == 0 -> {
                            // Pacote exatamente na ordem esperada
                            theirNextSeq = (theirNextSeq + pkt.payload.size.toLong()) and 0xFFFFFFFFL
                            dataToEnqueue = pkt.payload
                            needAck = true
                        }

                        diff < 0 -> {
                            // Retransmissão total ou parcial
                            val overlap = -diff
                            if (overlap < pkt.payload.size) {
                                val tail = pkt.payload.copyOfRange(overlap, pkt.payload.size)
                                theirNextSeq = (theirNextSeq + tail.size.toLong()) and 0xFFFFFFFFL
                                dataToEnqueue = tail
                            }
                            needAck = true
                        }

                        else -> {
                            // Pacote fora de ordem futuro: envia dup-ACK com o theirNextSeq esperado
                            needAck = true
                        }
                    }
                }
            }

            if (dataToEnqueue != null) {
                val bytes = dataToEnqueue!!
                // Enfileira sem bloquear a thread principal de leitura do TUN
                if (!uplinkQueue.offer(bytes)) {
                    // Em caso extremo de fila cheia, derruba o pacote sem travar o TUN
                    // (e reduz janela no ACK abaixo para aplicar backpressure real ao app)
                }
            }

            if ((flags and PacketCodec.TCP_FIN) != 0) {
                var acceptFin = false
                synchronized(stateLock) {
                    val endSeq = (pkt.seq + pkt.payload.size.toLong()) and 0xFFFFFFFFL
                    if (!clientFinReceived && PacketCodec.tcpSeqDiff(endSeq, theirNextSeq) <= 0) {
                        theirNextSeq = (theirNextSeq + 1L) and 0xFFFFFFFFL
                        clientFinReceived = true
                        acceptFin = true
                        needAck = true
                    }
                }
                if (acceptFin) {
                    uplinkQueue.offer(EOF_MARKER)
                }
            }

            if (needAck && established && !closed) {
                val advertisedWin = computeAdvertisedReceiveWindow()
                val ackPkt = synchronized(stateLock) {
                    PacketCodec.buildIpv4Tcp(
                        srcIp = serverIp,
                        dstIp = clientIp,
                        srcPort = serverPort,
                        dstPort = clientPort,
                        seq = mySeq,
                        ack = theirNextSeq,
                        flags = PacketCodec.TCP_ACK,
                        window = advertisedWin
                    )
                }
                writeToTun(ackPkt)
            }

            if (clientFinReceived && remoteFinSent &&
                PacketCodec.tcpSeqDiff(myAckedByClient, mySeq) >= 0
            ) {
                cleanupAndRemove()
            }
        }

        private fun computeAdvertisedReceiveWindow(): Int {
            val remainingSlots = (UPLINK_QUEUE_CAPACITY - uplinkQueue.size).coerceAtLeast(0)
            return if (remainingSlots <= 4) 0 else minOf(RECEIVE_WINDOW, remainingSlots * TCP_MSS)
        }

        private fun runUplinkLoop(sock: Socket) {
            try {
                val out = sock.getOutputStream()
                while (!closed && running.get()) {
                    val chunk = uplinkQueue.poll(5, TimeUnit.SECONDS) ?: continue
                    if (chunk === EOF_MARKER) {
                        runCatching { sock.shutdownOutput() }
                        break
                    }

                    lastActivityMs = System.currentTimeMillis()
                    if (firstPayloadPending.compareAndSet(true, false)) {
                        val fragRes = AntiDpiEngine.writeFragmentedFirstPayload(
                            out = out,
                            buf = chunk,
                            offset = 0,
                            length = chunk.size,
                            strategy = config.dpiStrategy
                        )
                        onBytesOut(chunk.size.toLong())
                        if (fragRes.wasFragmented) {
                            onFragmentedConnection(fragRes.detectedSni)
                            if (config.logDomains && fragRes.detectedSni != null) {
                                onLog("Anti-DPI ✓ ${fragRes.detectedSni}:$serverPort (${fragRes.fragmentsSent}x)")
                            }
                        }
                    } else {
                        out.write(chunk)
                        out.flush()
                        onBytesOut(chunk.size.toLong())
                    }
                }
            } catch (_: Exception) {
                if (!closed && running.get()) {
                    sendResetToClient()
                    cleanupAndRemove()
                }
            }
        }

        private fun runDownlinkLoop(sock: Socket) {
            val buf = ByteArray(TCP_MSS)
            try {
                sock.soTimeout = 60_000
                val input = sock.getInputStream()

                while (!closed && running.get()) {
                    // Controle de fluxo respeitando a janela anunciada pelo kernel Android
                    if (!waitForClientWindowSpace()) {
                        break
                    }

                    val n = try {
                        input.read(buf)
                    } catch (_: java.net.SocketTimeoutException) {
                        if (clientFinReceived) break else continue
                    }

                    if (n < 0) {
                        // Servidor remoto fechou normalmente -> envia FIN+ACK ao app
                        sendFinToClient()
                        break
                    }

                    if (n > 0) {
                        lastActivityMs = System.currentTimeMillis()
                        val dataPkt = synchronized(stateLock) {
                            val seqToUse = mySeq
                            mySeq = (mySeq + n.toLong()) and 0xFFFFFFFFL
                            PacketCodec.buildIpv4Tcp(
                                srcIp = serverIp,
                                dstIp = clientIp,
                                srcPort = serverPort,
                                dstPort = clientPort,
                                seq = seqToUse,
                                ack = theirNextSeq,
                                flags = PacketCodec.TCP_PSH or PacketCodec.TCP_ACK,
                                window = computeAdvertisedReceiveWindow(),
                                payload = buf,
                                payloadOffset = 0,
                                payloadLength = n
                            )
                        }
                        writeToTun(dataPkt)
                        onBytesIn(n.toLong())
                    }
                }
            } catch (_: Exception) {
                if (!closed && running.get()) {
                    sendResetToClient()
                }
            } finally {
                if (!remoteFinSent || clientFinReceived) {
                    cleanupAndRemove()
                }
            }
        }

        private fun waitForClientWindowSpace(): Boolean {
            var zeroWindowWaits = 0
            while (!closed && running.get()) {
                val canSend = synchronized(stateLock) {
                    val inFlight = PacketCodec.tcpSeqDiff(mySeq, myAckedByClient).coerceAtLeast(0)
                    val allowed = clientWindow.coerceIn(0, 65_535)
                    inFlight + TCP_MSS <= allowed || (inFlight == 0 && allowed > 0)
                }
                if (canSend) return true

                zeroWindowWaits++
                if (zeroWindowWaits > 200) { // ~10 segundos travado em janela 0
                    return false
                }
                synchronized(windowWaitLock) {
                    runCatching { windowWaitLock.wait(50L) }
                }
            }
            return false
        }

        private fun sendFinToClient() {
            if (closed || remoteFinSent) return
            val finPkt = synchronized(stateLock) {
                if (remoteFinSent) return
                remoteFinSent = true
                val seqToUse = mySeq
                mySeq = (mySeq + 1L) and 0xFFFFFFFFL
                PacketCodec.buildIpv4Tcp(
                    srcIp = serverIp,
                    dstIp = clientIp,
                    srcPort = serverPort,
                    dstPort = clientPort,
                    seq = seqToUse,
                    ack = theirNextSeq,
                    flags = PacketCodec.TCP_FIN or PacketCodec.TCP_ACK,
                    window = computeAdvertisedReceiveWindow()
                )
            }
            writeToTun(finPkt)
        }

        private fun sendResetToClient() {
            if (closed) return
            val rstPkt = synchronized(stateLock) {
                PacketCodec.buildIpv4Tcp(
                    srcIp = serverIp,
                    dstIp = clientIp,
                    srcPort = serverPort,
                    dstPort = clientPort,
                    seq = mySeq,
                    ack = theirNextSeq,
                    flags = PacketCodec.TCP_RST or PacketCodec.TCP_ACK,
                    window = 0
                )
            }
            writeToTun(rstPkt)
        }

        fun closeSilently() {
            if (closed) return
            closed = true
            uplinkQueue.offer(EOF_MARKER)
            synchronized(windowWaitLock) {
                windowWaitLock.notifyAll()
            }
            runCatching { remoteSocket?.close() }
            remoteSocket = null
        }

        private fun cleanupAndRemove() {
            closeSilently()
            sessions.remove(key, this)
        }
    }

    companion object {
        const val TCP_MSS = 1360
        private const val RECEIVE_WINDOW = 65_535
        private const val UPLINK_QUEUE_CAPACITY = 96
        private const val MAX_CONCURRENT_SESSIONS = 384
        private val EOF_MARKER = ByteArray(0)
    }
}
