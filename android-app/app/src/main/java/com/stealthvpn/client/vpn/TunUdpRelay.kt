package com.stealthvpn.client.vpn

import java.io.Closeable
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Relay NAT UDP em espaço de usuário para datagramas não-DNS e não-QUIC (chamadas WhatsApp,
 * STUN/WebRTC, jogos, NTP), usando DatagramSockets protegidos por VpnService.protect().
 */
class TunUdpRelay(
    private val protectDatagramSocket: (DatagramSocket) -> Boolean,
    private val writeToTun: (ByteArray) -> Unit,
    private val onBytesIn: (Long) -> Unit,
    private val onBytesOut: (Long) -> Unit
) : Closeable {

    data class UdpKey(
        val srcIpInt: Int,
        val srcPort: Int,
        val dstIpInt: Int,
        val dstPort: Int
    )

    private class UdpSession(
        val key: UdpKey,
        val clientIp: ByteArray,
        val clientPort: Int,
        val socket: DatagramSocket
    ) {
        @Volatile
        var lastActivityMs: Long = System.currentTimeMillis()
    }

    private val running = AtomicBoolean(true)
    private val sessions = ConcurrentHashMap<UdpKey, UdpSession>()
    private val workerPool = Executors.newCachedThreadPool { r ->
        Thread(r, "StealthVPN-UDP").apply { isDaemon = true }
    }
    private val reaper: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "StealthVPN-UDP-Reaper").apply { isDaemon = true }
    }

    init {
        reaper.scheduleAtFixedRate(::reapIdleSessions, 20, 20, TimeUnit.SECONDS)
    }

    fun forwardIpv4Udp(pkt: PacketCodec.UdpPacket) {
        if (!running.get() || pkt.isIpv6) return

        val key = UdpKey(
            srcIpInt = PacketCodec.readInt32(pkt.srcIp, 0),
            srcPort = pkt.srcPort,
            dstIpInt = PacketCodec.readInt32(pkt.dstIp, 0),
            dstPort = pkt.dstPort
        )

        val session = sessions[key] ?: createSession(key, pkt) ?: return
        session.lastActivityMs = System.currentTimeMillis()

        workerPool.execute {
            runCatching {
                val destAddr = InetAddress.getByAddress(pkt.dstIp)
                val outPacket = DatagramPacket(pkt.payload, pkt.payload.size, destAddr, pkt.dstPort)
                session.socket.send(outPacket)
                onBytesOut(pkt.payload.size.toLong())
            }
        }
    }

    private fun createSession(key: UdpKey, pkt: PacketCodec.UdpPacket): UdpSession? {
        if (sessions.size >= MAX_UDP_SESSIONS) return null
        val sock = runCatching { DatagramSocket() }.getOrNull() ?: return null
        if (!protectDatagramSocket(sock)) {
            runCatching { sock.close() }
            return null
        }
        runCatching { sock.soTimeout = 30_000 }

        val session = UdpSession(
            key = key,
            clientIp = pkt.srcIp,
            clientPort = pkt.srcPort,
            socket = sock
        )
        val existing = sessions.putIfAbsent(key, session)
        if (existing != null) {
            runCatching { sock.close() }
            return existing
        }

        workerPool.execute {
            val recvBuf = ByteArray(2048)
            val dp = DatagramPacket(recvBuf, recvBuf.size)
            try {
                while (running.get() && !sock.isClosed) {
                    try {
                        sock.receive(dp)
                    } catch (_: java.net.SocketTimeoutException) {
                        if (System.currentTimeMillis() - session.lastActivityMs > 45_000L) break
                        continue
                    }

                    val len = dp.length
                    if (len <= 0) continue
                    val fromIp = dp.address?.address ?: continue
                    if (fromIp.size != 4) continue

                    session.lastActivityMs = System.currentTimeMillis()
                    val payloadCopy = recvBuf.copyOf(len)
                    val replyPacket = PacketCodec.buildIpv4Udp(
                        srcIp = fromIp,
                        dstIp = session.clientIp,
                        srcPort = dp.port,
                        dstPort = session.clientPort,
                        payload = payloadCopy
                    )
                    writeToTun(replyPacket)
                    onBytesIn(len.toLong())
                }
            } catch (_: Exception) {
            } finally {
                runCatching { sock.close() }
                sessions.remove(key, session)
            }
        }
        return session
    }

    private fun reapIdleSessions() {
        val now = System.currentTimeMillis()
        for ((key, session) in sessions) {
            if (now - session.lastActivityMs > 45_000L) {
                runCatching { session.socket.close() }
                sessions.remove(key, session)
            }
        }
    }

    override fun close() {
        running.set(false)
        reaper.shutdownNow()
        for ((key, session) in sessions) {
            runCatching { session.socket.close() }
            sessions.remove(key, session)
        }
        workerPool.shutdownNow()
    }

    companion object {
        private const val MAX_UDP_SESSIONS = 128
    }
}
