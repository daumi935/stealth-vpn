package com.stealthvpn.client.vpn

/**
 * Codificador/decodificador completo de pacotes Layer-3/Layer-4 (IPv4, IPv6-UDP, TCP, UDP e ICMP)
 * usados pelo motor TUN 100% local do StealthVPN.
 */
object PacketCodec {

    const val PROTO_ICMP = 1
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17
    const val PROTO_ICMPV6 = 58

    const val TCP_FIN = 0x01
    const val TCP_SYN = 0x02
    const val TCP_RST = 0x04
    const val TCP_PSH = 0x08
    const val TCP_ACK = 0x10

    private const val MAX_UDP_DNS_PAYLOAD = 1350

    data class TcpPacket(
        val srcIp: ByteArray,
        val dstIp: ByteArray,
        val srcIpInt: Int,
        val dstIpInt: Int,
        val srcPort: Int,
        val dstPort: Int,
        val seq: Long,
        val ack: Long,
        val flags: Int,
        val window: Int,
        val payload: ByteArray
    )

    data class UdpPacket(
        val isIpv6: Boolean,
        val srcIp: ByteArray,
        val dstIp: ByteArray,
        val srcPort: Int,
        val dstPort: Int,
        val payload: ByteArray
    )

    fun ipVersion(buf: ByteArray, length: Int): Int {
        if (length < 1 || length > buf.size) return 0
        return (buf[0].toInt() ushr 4) and 0x0F
    }

    fun ipv4Protocol(buf: ByteArray, length: Int): Int {
        if (length < 20) return -1
        return buf[9].toInt() and 0xFF
    }

    fun parseIpv4Tcp(buf: ByteArray, length: Int): TcpPacket? {
        if (length < 40 || length > buf.size) return null
        if (((buf[0].toInt() ushr 4) and 0x0F) != 4) return null
        if ((buf[9].toInt() and 0xFF) != PROTO_TCP) return null

        val ihl = (buf[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 20) return null

        val totalIpLen = readUint16(buf, 2).coerceAtMost(length)
        if (totalIpLen < ihl + 20) return null

        val tcpHeaderLen = ((buf[ihl + 12].toInt() ushr 4) and 0x0F) * 4
        if (tcpHeaderLen < 20 || ihl + tcpHeaderLen > totalIpLen) return null

        val srcIp = buf.copyOfRange(12, 16)
        val dstIp = buf.copyOfRange(16, 20)
        val srcIpInt = readInt32(buf, 12)
        val dstIpInt = readInt32(buf, 16)

        val srcPort = readUint16(buf, ihl)
        val dstPort = readUint16(buf, ihl + 2)
        val seq = readUint32(buf, ihl + 4)
        val ack = readUint32(buf, ihl + 8)
        val flags = buf[ihl + 13].toInt() and 0x3F
        val window = readUint16(buf, ihl + 14)

        val payloadStart = ihl + tcpHeaderLen
        val payloadLen = (totalIpLen - payloadStart).coerceAtLeast(0)
        val payload = if (payloadLen > 0) {
            buf.copyOfRange(payloadStart, payloadStart + payloadLen)
        } else {
            ByteArray(0)
        }

        return TcpPacket(
            srcIp = srcIp,
            dstIp = dstIp,
            srcIpInt = srcIpInt,
            dstIpInt = dstIpInt,
            srcPort = srcPort,
            dstPort = dstPort,
            seq = seq,
            ack = ack,
            flags = flags,
            window = window,
            payload = payload
        )
    }

    /**
     * Constrói um pacote IPv4 + TCP válido. Se mssOption > 0 (ex.: SYN+ACK), adiciona a opção MSS (4 bytes)
     * sem WSCALE/TS/SACK para manter janela exata de 16 bits e cabeçalhos de dados de 20 bytes.
     */
    fun buildIpv4Tcp(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        window: Int,
        payload: ByteArray = ByteArray(0),
        payloadOffset: Int = 0,
        payloadLength: Int = payload.size,
        mssOption: Int = 0
    ): ByteArray {
        val ipHeaderLen = 20
        val tcpHeaderLen = if (mssOption > 0) 24 else 20
        val tcpLen = tcpHeaderLen + payloadLength
        val totalLen = ipHeaderLen + tcpLen
        val pkt = ByteArray(totalLen)

        // IPv4 Header
        pkt[0] = 0x45.toByte()
        pkt[1] = 0x00
        writeUint16(pkt, 2, totalLen)
        writeUint16(pkt, 4, 0)
        writeUint16(pkt, 6, 0x4000) // DF
        pkt[8] = 64
        pkt[9] = PROTO_TCP.toByte()
        writeUint16(pkt, 10, 0)
        System.arraycopy(srcIp, 0, pkt, 12, 4)
        System.arraycopy(dstIp, 0, pkt, 16, 4)
        writeUint16(pkt, 10, computeChecksum(pkt, 0, ipHeaderLen))

        // TCP Header
        val tcpOff = ipHeaderLen
        writeUint16(pkt, tcpOff, srcPort)
        writeUint16(pkt, tcpOff + 2, dstPort)
        writeUint32(pkt, tcpOff + 4, seq)
        writeUint32(pkt, tcpOff + 8, ack)
        pkt[tcpOff + 12] = ((tcpHeaderLen / 4) shl 4).toByte()
        pkt[tcpOff + 13] = (flags and 0x3F).toByte()
        writeUint16(pkt, tcpOff + 14, window.coerceIn(0, 65535))
        writeUint16(pkt, tcpOff + 16, 0) // Checksum placeholder
        writeUint16(pkt, tcpOff + 18, 0) // Urgent pointer

        if (mssOption > 0) {
            pkt[tcpOff + 20] = 0x02 // Kind = Maximum Segment Size
            pkt[tcpOff + 21] = 0x04 // Length = 4
            writeUint16(pkt, tcpOff + 22, mssOption)
        }

        if (payloadLength > 0) {
            System.arraycopy(payload, payloadOffset, pkt, tcpOff + tcpHeaderLen, payloadLength)
        }

        val tcpChecksum = computeIpv4TransportChecksum(srcIp, dstIp, PROTO_TCP, pkt, tcpOff, tcpLen)
        writeUint16(pkt, tcpOff + 16, tcpChecksum)
        return pkt
    }

    fun parseIpv4Udp(buf: ByteArray, length: Int): UdpPacket? {
        if (length < 28 || length > buf.size) return null
        if (((buf[0].toInt() ushr 4) and 0x0F) != 4) return null
        if ((buf[9].toInt() and 0xFF) != PROTO_UDP) return null

        val ihl = (buf[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8) return null

        val totalIpLen = readUint16(buf, 2).coerceAtMost(length)
        if (totalIpLen < ihl + 8) return null

        val srcIp = buf.copyOfRange(12, 16)
        val dstIp = buf.copyOfRange(16, 20)
        val srcPort = readUint16(buf, ihl)
        val dstPort = readUint16(buf, ihl + 2)
        val udpLen = readUint16(buf, ihl + 4)
        val payloadLen = (udpLen - 8).coerceAtMost(totalIpLen - ihl - 8)
        if (payloadLen <= 0) return null

        return UdpPacket(
            isIpv6 = false,
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            payload = buf.copyOfRange(ihl + 8, ihl + 8 + payloadLen)
        )
    }

    fun parseIpv6Udp(buf: ByteArray, length: Int): UdpPacket? {
        if (length < 48 || length > buf.size) return null
        if (((buf[0].toInt() ushr 4) and 0x0F) != 6) return null
        val nextHeader = buf[6].toInt() and 0xFF
        if (nextHeader != PROTO_UDP) return null

        val payloadLen6 = readUint16(buf, 4).coerceAtMost(length - 40)
        if (payloadLen6 < 8) return null

        val srcIp = buf.copyOfRange(8, 24)
        val dstIp = buf.copyOfRange(24, 40)
        val srcPort = readUint16(buf, 40)
        val dstPort = readUint16(buf, 42)
        val udpLen = readUint16(buf, 44)
        val dataLen = (udpLen - 8).coerceAtMost(payloadLen6 - 8)
        if (dataLen <= 0) return null

        return UdpPacket(
            isIpv6 = true,
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            payload = buf.copyOfRange(48, 48 + dataLen)
        )
    }

    fun buildIpv4Udp(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
        truncateAsDnsIfOversize: Boolean = false
    ): ByteArray {
        val safePayload = if (truncateAsDnsIfOversize && payload.size > MAX_UDP_DNS_PAYLOAD) {
            payload.copyOf(MAX_UDP_DNS_PAYLOAD).also {
                if (it.size >= 4) it[2] = (it[2].toInt() or 0x02).toByte()
            }
        } else {
            payload
        }

        val ipHeaderLen = 20
        val udpLen = 8 + safePayload.size
        val totalLen = ipHeaderLen + udpLen
        val pkt = ByteArray(totalLen)

        pkt[0] = 0x45.toByte()
        writeUint16(pkt, 2, totalLen)
        writeUint16(pkt, 6, 0x4000)
        pkt[8] = 64
        pkt[9] = PROTO_UDP.toByte()
        System.arraycopy(srcIp, 0, pkt, 12, 4)
        System.arraycopy(dstIp, 0, pkt, 16, 4)
        writeUint16(pkt, 10, computeChecksum(pkt, 0, ipHeaderLen))

        writeUint16(pkt, 20, srcPort)
        writeUint16(pkt, 22, dstPort)
        writeUint16(pkt, 24, udpLen)
        writeUint16(pkt, 26, 0)
        System.arraycopy(safePayload, 0, pkt, 28, safePayload.size)

        val udpSum = computeIpv4TransportChecksum(srcIp, dstIp, PROTO_UDP, pkt, 20, udpLen)
        writeUint16(pkt, 26, if (udpSum == 0) 0xFFFF else udpSum)
        return pkt
    }

    fun buildIpv6Udp(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLen = 8 + payload.size
        val pkt = ByteArray(40 + udpLen)

        pkt[0] = 0x60.toByte() // IPv6 version 6
        writeUint16(pkt, 4, udpLen)
        pkt[6] = PROTO_UDP.toByte()
        pkt[7] = 64 // Hop limit
        System.arraycopy(srcIp, 0, pkt, 8, 16)
        System.arraycopy(dstIp, 0, pkt, 24, 16)

        writeUint16(pkt, 40, srcPort)
        writeUint16(pkt, 42, dstPort)
        writeUint16(pkt, 44, udpLen)
        writeUint16(pkt, 46, 0)
        System.arraycopy(payload, 0, pkt, 48, payload.size)

        val sum = computeIpv6TransportChecksum(srcIp, dstIp, PROTO_UDP, pkt, 40, udpLen)
        writeUint16(pkt, 46, if (sum == 0) 0xFFFF else sum)
        return pkt
    }

    /**
     * Gera um pacote ICMPv4 Destination Unreachable / Port Unreachable (Type 3, Code 3).
     * Usado ao interceptar QUIC (UDP/443) para forçar TikTok, YouTube, Instagram e Chrome a caírem
     * instantaneamente (<2ms) para TCP/TLS 443, onde o motor Anti-DPI fragmenta o SNI!
     */
    fun buildIpv4IcmpPortUnreachable(originalPacket: ByteArray, originalLength: Int): ByteArray? {
        if (originalLength < 28 || originalLength > originalPacket.size) return null
        val origIhl = (originalPacket[0].toInt() and 0x0F) * 4
        if (origIhl < 20 || originalLength < origIhl + 8) return null

        val quotedLen = minOf(originalLength, origIhl + 8)
        val icmpLen = 8 + quotedLen
        val totalLen = 20 + icmpLen
        val pkt = ByteArray(totalLen)

        // Responder do destino original -> cliente original
        val srcIp = originalPacket.copyOfRange(16, 20)
        val dstIp = originalPacket.copyOfRange(12, 16)

        pkt[0] = 0x45.toByte()
        writeUint16(pkt, 2, totalLen)
        writeUint16(pkt, 6, 0x4000)
        pkt[8] = 64
        pkt[9] = PROTO_ICMP.toByte()
        System.arraycopy(srcIp, 0, pkt, 12, 4)
        System.arraycopy(dstIp, 0, pkt, 16, 4)
        writeUint16(pkt, 10, computeChecksum(pkt, 0, 20))

        // ICMP Type 3 (Destination Unreachable), Code 3 (Port Unreachable)
        pkt[20] = 3
        pkt[21] = 3
        writeUint16(pkt, 22, 0) // checksum placeholder
        writeUint32(pkt, 24, 0) // unused
        System.arraycopy(originalPacket, 0, pkt, 28, quotedLen)
        writeUint16(pkt, 22, computeChecksum(pkt, 20, icmpLen))

        return pkt
    }

    /**
     * Gera ICMPv6 Destination Unreachable / Address Unreachable (Type 1, Code 3) para impedir
     * travamento de 10s em apps tentando conexões IPv6 literais quando estamos em modo IPv4 Anti-DPI.
     */
    fun buildIpv6IcmpUnreachable(originalPacket: ByteArray, originalLength: Int): ByteArray? {
        if (originalLength < 48 || originalLength > originalPacket.size) return null
        val origNextHdr = originalPacket[6].toInt() and 0xFF
        if (origNextHdr == PROTO_ICMPV6) return null

        val quotedLen = minOf(originalLength, 96)
        val icmpLen = 8 + quotedLen
        val pkt = ByteArray(40 + icmpLen)

        val srcIp = originalPacket.copyOfRange(24, 40)
        val dstIp = originalPacket.copyOfRange(8, 24)

        pkt[0] = 0x60.toByte()
        writeUint16(pkt, 4, icmpLen)
        pkt[6] = PROTO_ICMPV6.toByte()
        pkt[7] = 64
        System.arraycopy(srcIp, 0, pkt, 8, 16)
        System.arraycopy(dstIp, 0, pkt, 24, 16)

        pkt[40] = 1 // Destination Unreachable
        pkt[41] = 3 // Address Unreachable
        writeUint16(pkt, 42, 0)
        writeUint32(pkt, 44, 0)
        System.arraycopy(originalPacket, 0, pkt, 48, quotedLen)

        val csum = computeIpv6TransportChecksum(srcIp, dstIp, PROTO_ICMPV6, pkt, 40, icmpLen)
        writeUint16(pkt, 42, csum)
        return pkt
    }

    fun computeChecksum(buf: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = 0
        while (i + 1 < length) {
            sum += readUint16(buf, offset + i).toLong()
            i += 2
        }
        if (i < length) {
            sum += ((buf[offset + i].toInt() and 0xFF) shl 8).toLong()
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    private fun computeIpv4TransportChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        protocol: Int,
        buf: ByteArray,
        offset: Int,
        length: Int
    ): Int {
        var sum = 0L
        sum += readUint16(srcIp, 0).toLong()
        sum += readUint16(srcIp, 2).toLong()
        sum += readUint16(dstIp, 0).toLong()
        sum += readUint16(dstIp, 2).toLong()
        sum += protocol.toLong()
        sum += length.toLong()

        var i = 0
        while (i + 1 < length) {
            sum += readUint16(buf, offset + i).toLong()
            i += 2
        }
        if (i < length) {
            sum += ((buf[offset + i].toInt() and 0xFF) shl 8).toLong()
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    private fun computeIpv6TransportChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        nextHeader: Int,
        buf: ByteArray,
        offset: Int,
        length: Int
    ): Int {
        var sum = 0L
        for (i in 0 until 16 step 2) {
            sum += readUint16(srcIp, i).toLong()
            sum += readUint16(dstIp, i).toLong()
        }
        sum += ((length ushr 16) and 0xFFFF).toLong()
        sum += (length and 0xFFFF).toLong()
        sum += nextHeader.toLong()

        var i = 0
        while (i + 1 < length) {
            sum += readUint16(buf, offset + i).toLong()
            i += 2
        }
        if (i < length) {
            sum += ((buf[offset + i].toInt() and 0xFF) shl 8).toLong()
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    fun readUint16(buf: ByteArray, pos: Int): Int {
        return ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
    }

    fun readUint32(buf: ByteArray, pos: Int): Long {
        return ((buf[pos].toLong() and 0xFF) shl 24) or
            ((buf[pos + 1].toLong() and 0xFF) shl 16) or
            ((buf[pos + 2].toLong() and 0xFF) shl 8) or
            (buf[pos + 3].toLong() and 0xFF)
    }

    fun readInt32(buf: ByteArray, pos: Int): Int {
        return ((buf[pos].toInt() and 0xFF) shl 24) or
            ((buf[pos + 1].toInt() and 0xFF) shl 16) or
            ((buf[pos + 2].toInt() and 0xFF) shl 8) or
            (buf[pos + 3].toInt() and 0xFF)
    }

    fun writeUint16(buf: ByteArray, pos: Int, value: Int) {
        buf[pos] = ((value ushr 8) and 0xFF).toByte()
        buf[pos + 1] = (value and 0xFF).toByte()
    }

    fun writeUint32(buf: ByteArray, pos: Int, value: Long) {
        buf[pos] = ((value ushr 24) and 0xFF).toByte()
        buf[pos + 1] = ((value ushr 16) and 0xFF).toByte()
        buf[pos + 2] = ((value ushr 8) and 0xFF).toByte()
        buf[pos + 3] = (value and 0xFF).toByte()
    }

    /**
     * Diferença modular assinada entre dois números de sequência TCP de 32 bits.
     */
    fun tcpSeqDiff(a: Long, b: Long): Int {
        return ((a - b) and 0xFFFFFFFFL).toInt()
    }
}
