package com.stealthvpn.client.vpn

import com.stealthvpn.client.model.DpiSplitStrategy
import java.io.FilterOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.Socket
import java.net.SocketAddress
import java.nio.channels.SocketChannel
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Motor 100% local de dessincronização e fragmentação Anti-DPI (estilo ByeDPI / GoodbyeDPI).
 *
 * Intercepta o primeiro pacote TLS ClientHello ou HTTP e divide os bytes em múltiplos registros TLS
 * válidos / múltiplos segmentos TCP com TCP_NODELAY + micro-pacing, impedindo que firewalls DPI
 * de redes Wi-Fi (Fortinet, MikroTik, Cisco, Sophos, pfSense, operadoras) identifiquem o SNI
 * de apps como TikTok, Instagram, YouTube, WhatsApp e navegadores.
 */
object AntiDpiEngine {

    data class SniMatch(
        val hostName: String,
        val hostOffsetInBuffer: Int,
        val hostLength: Int
    )

    data class FragmentResult(
        val wasFragmented: Boolean,
        val detectedSni: String?,
        val fragmentsSent: Int
    )

    fun extractTlsSni(buf: ByteArray, offset: Int = 0, length: Int = buf.size - offset): SniMatch? {
        val end = offset + length
        if (length < 44 || end > buf.size) return null

        // ContentType 0x16 = Handshake, Major Version 0x03 (TLS 1.0..1.3)
        if (buf[offset] != 0x16.toByte() || buf[offset + 1] != 0x03.toByte()) return null

        val recordLen = readUint16(buf, offset + 3)
        val recordEnd = minOf(end, offset + 5 + recordLen)

        var pos = offset + 5
        if (pos + 38 > recordEnd) return null

        // HandshakeType 0x01 = ClientHello
        if (buf[pos] != 0x01.toByte()) return null

        // HandshakeType(1) + HandshakeLength(3) + ClientVersion(2) + Random(32) = 38 bytes
        pos += 38

        // Session ID
        if (pos + 1 > recordEnd) return null
        val sessionIdLen = buf[pos].toInt() and 0xFF
        pos += 1 + sessionIdLen

        // Cipher Suites
        if (pos + 2 > recordEnd) return null
        val cipherSuitesLen = readUint16(buf, pos)
        pos += 2 + cipherSuitesLen

        // Compression Methods
        if (pos + 1 > recordEnd) return null
        val compressionLen = buf[pos].toInt() and 0xFF
        pos += 1 + compressionLen

        // Extensions Length
        if (pos + 2 > recordEnd) return null
        val extensionsLen = readUint16(buf, pos)
        pos += 2
        val extensionsEnd = minOf(recordEnd, pos + extensionsLen)

        while (pos + 4 <= extensionsEnd) {
            val extType = readUint16(buf, pos)
            val extLen = readUint16(buf, pos + 2)
            pos += 4
            if (pos + extLen > extensionsEnd) break

            // 0x0000 = server_name (SNI)
            if (extType == 0x0000 && extLen >= 5) {
                var sniPos = pos + 2
                val sniEnd = pos + extLen
                while (sniPos + 3 <= sniEnd) {
                    val nameType = buf[sniPos].toInt() and 0xFF
                    val nameLen = readUint16(buf, sniPos + 1)
                    sniPos += 3
                    if (sniPos + nameLen > sniEnd) break
                    if (nameType == 0x00 && nameLen > 0) {
                        val host = String(buf, sniPos, nameLen, Charsets.US_ASCII)
                        return SniMatch(
                            hostName = host,
                            hostOffsetInBuffer = sniPos,
                            hostLength = nameLen
                        )
                    }
                    sniPos += nameLen
                }
            }
            pos += extLen
        }
        return null
    }

    /**
     * Divide um único registro TLS Handshake (0x16) em N registros TLS Handshake 100% válidos (RFC 8446)
     * nos pontos de corte especificados (relativos ao payload do registro TLS).
     */
    fun splitSingleTlsRecordAt(
        buf: ByteArray,
        offset: Int,
        length: Int,
        payloadCutPoints: List<Int>
    ): List<ByteArray>? {
        if (length < 12 || offset + length > buf.size) return null
        if (buf[offset] != 0x16.toByte() || buf[offset + 1] != 0x03.toByte()) return null

        val recordLen = readUint16(buf, offset + 3)
        if (5 + recordLen != length || recordLen < 4) return null

        val validCuts = payloadCutPoints
            .filter { it in 1 until recordLen }
            .distinct()
            .sorted()
        if (validCuts.isEmpty()) return null

        val payloadStart = offset + 5
        val versionMajor = buf[offset + 1]
        val versionMinor = buf[offset + 2]

        val result = ArrayList<ByteArray>(validCuts.size + 1)
        var prev = 0
        for (cut in validCuts + recordLen) {
            val partLen = cut - prev
            val rec = ByteArray(5 + partLen)
            rec[0] = 0x16
            rec[1] = versionMajor
            rec[2] = versionMinor
            rec[3] = ((partLen ushr 8) and 0xFF).toByte()
            rec[4] = (partLen and 0xFF).toByte()
            System.arraycopy(buf, payloadStart + prev, rec, 5, partLen)
            result.add(rec)
            prev = cut
        }
        return result
    }

    /**
     * Helper para dividir um registro TLS em 2 partes exatamente no meio do SNI.
     */
    fun splitSingleTlsRecord(
        buf: ByteArray,
        offset: Int = 0,
        length: Int = buf.size - offset
    ): Pair<ByteArray, ByteArray>? {
        val sni = extractTlsSni(buf, offset, length)
        val recordLen = if (length >= 5) readUint16(buf, offset + 3) else return null
        val payloadStart = offset + 5
        val midCut = if (sni != null && sni.hostLength >= 2) {
            (sni.hostOffsetInBuffer + (sni.hostLength / 2) - payloadStart).coerceIn(1, recordLen - 1)
        } else {
            2.coerceAtMost(recordLen - 1)
        }
        val parts = splitSingleTlsRecordAt(buf, offset, length, listOf(midCut)) ?: return null
        return if (parts.size == 2) parts[0] to parts[1] else null
    }

    /**
     * Aplica fragmentação Anti-DPI ao primeiro payload da conexão (TLS ClientHello ou HTTP).
     * Usa micro-pacing (1 ms entre segmentos) com TCP_NODELAY para garantir que o kernel Android
     * transmita pacotes TCP realmente separados na interface Wi-Fi.
     */
    @Throws(IOException::class)
    fun writeFragmentedFirstPayload(
        out: OutputStream,
        buf: ByteArray,
        offset: Int,
        length: Int,
        strategy: DpiSplitStrategy,
        pacingDelayMs: Long = 1L
    ): FragmentResult {
        if (length <= 4) {
            out.write(buf, offset, length)
            out.flush()
            return FragmentResult(false, null, 1)
        }

        // Caso 1: Handshake TLS ClientHello (0x16 0x03 ...)
        if (buf[offset] == 0x16.toByte() && buf[offset + 1] == 0x03.toByte()) {
            val sni = extractTlsSni(buf, offset, length)
            val payloadStart = offset + 5

            when (strategy) {
                DpiSplitStrategy.TLS_MULTI_SNI_SPLIT -> {
                    val midInPayload = if (sni != null && sni.hostLength >= 2) {
                        sni.hostOffsetInBuffer + (sni.hostLength / 2) - payloadStart
                    } else {
                        24
                    }
                    // Divide em 3 registros TLS válidos: [0..2], [2..midSNI], [midSNI..end]
                    val records = splitSingleTlsRecordAt(buf, offset, length, listOf(2, midInPayload))
                    if (records != null && records.size >= 2) {
                        writeChunksWithPacing(out, records, pacingDelayMs)
                        return FragmentResult(true, sni?.hostName, records.size)
                    }
                }

                DpiSplitStrategy.TLS_RECORD_SNI_SPLIT -> {
                    val splitPair = splitSingleTlsRecord(buf, offset, length)
                    if (splitPair != null) {
                        writeChunksWithPacing(out, listOf(splitPair.first, splitPair.second), pacingDelayMs)
                        return FragmentResult(true, sni?.hostName, 2)
                    }
                }

                DpiSplitStrategy.TCP_MULTI_SNI_SPLIT -> {
                    // Cai direto no multi-split TCP abaixo
                }
            }

            // Multi-split na camada TCP (usado em TCP_MULTI_SNI_SPLIT ou quando o ClientHello é pós-quântico > 1 segmento):
            // Quebra em 3 segmentos TCP distintos: [0..2], [2..midSNI], [midSNI..end]
            val midInBuf = if (sni != null && sni.hostLength >= 2) {
                (sni.hostOffsetInBuffer + (sni.hostLength / 2) - offset).coerceIn(3, length - 1)
            } else {
                minOf(48, length - 1)
            }
            val tcpCuts = listOf(2, midInBuf).filter { it in 1 until length }.distinct().sorted()
            if (tcpCuts.isNotEmpty()) {
                var prev = 0
                var count = 0
                for (cut in tcpCuts + length) {
                    out.write(buf, offset + prev, cut - prev)
                    out.flush()
                    count++
                    prev = cut
                    if (prev < length && pacingDelayMs > 0L) {
                        runCatching { Thread.sleep(pacingDelayMs) }
                    }
                }
                return FragmentResult(true, sni?.hostName, count)
            }
        }

        // Caso 2: HTTP em texto claro (porta 80) -> mistura caixa "hOsT:" + split TCP no meio do domínio
        if (looksLikePlainHttp(buf, offset, length)) {
            val copy = buf.copyOfRange(offset, offset + length)
            val hostValueMid = mixHttpHostHeaderInPlace(copy)
            if (hostValueMid != null && hostValueMid in 2 until copy.size) {
                out.write(copy, 0, hostValueMid)
                out.flush()
                if (pacingDelayMs > 0L) runCatching { Thread.sleep(pacingDelayMs) }
                out.write(copy, hostValueMid, copy.size - hostValueMid)
                out.flush()
                return FragmentResult(true, null, 2)
            }
        }

        out.write(buf, offset, length)
        out.flush()
        return FragmentResult(false, null, 1)
    }

    private fun writeChunksWithPacing(out: OutputStream, chunks: List<ByteArray>, pacingDelayMs: Long) {
        chunks.forEachIndexed { idx, chunk ->
            out.write(chunk)
            out.flush()
            if (idx < chunks.lastIndex && pacingDelayMs > 0L) {
                runCatching { Thread.sleep(pacingDelayMs) }
            }
        }
    }

    private fun looksLikePlainHttp(buf: ByteArray, offset: Int, length: Int): Boolean {
        if (length < 16) return false
        val prefix = String(buf, offset, minOf(length, 8), Charsets.US_ASCII)
        return prefix.startsWith("GET ") ||
            prefix.startsWith("POST ") ||
            prefix.startsWith("HEAD ") ||
            prefix.startsWith("PUT ") ||
            prefix.startsWith("OPTIONS ")
    }

    private fun mixHttpHostHeaderInPlace(copy: ByteArray): Int? {
        val text = String(copy, Charsets.ISO_8859_1)
        val idx = text.indexOf("\r\nHost:", ignoreCase = true)
        if (idx < 0) return null
        val hStart = idx + 2
        if (hStart + 5 >= copy.size) return null

        copy[hStart] = 'h'.code.toByte()
        copy[hStart + 1] = 'O'.code.toByte()
        copy[hStart + 2] = 's'.code.toByte()
        copy[hStart + 3] = 'T'.code.toByte()

        val lineEnd = text.indexOf("\r\n", hStart + 5).let { if (it < 0) copy.size else it }
        val valueStart = (hStart + 5).coerceAtMost(lineEnd)
        return valueStart + ((lineEnd - valueStart) / 2)
    }

    private fun readUint16(buf: ByteArray, pos: Int): Int {
        return ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
    }
}

/**
 * Wrapper de Socket que aplica fragmentação Anti-DPI ao primeiro pacote TLS ClientHello
 * emitido por um SSLSocket sobreposto (usado no DohResolver).
 */
class AntiDpiSocketWrapper(
    private val delegate: Socket,
    private val strategy: DpiSplitStrategy
) : Socket() {

    private val firstWritePending = AtomicBoolean(true)

    override fun getInputStream(): InputStream = delegate.getInputStream()

    override fun getOutputStream(): OutputStream {
        val rawOut = delegate.getOutputStream()
        return object : FilterOutputStream(rawOut) {
            override fun write(b: ByteArray, off: Int, len: Int) {
                if (len > 0 && firstWritePending.compareAndSet(true, false)) {
                    AntiDpiEngine.writeFragmentedFirstPayload(rawOut, b, off, len, strategy)
                } else {
                    rawOut.write(b, off, len)
                }
            }

            override fun write(b: Int) {
                write(byteArrayOf(b.toByte()), 0, 1)
            }
        }
    }

    override fun close() = delegate.close()
    override fun isClosed(): Boolean = delegate.isClosed
    override fun isConnected(): Boolean = delegate.isConnected
    override fun getInetAddress(): InetAddress? = delegate.inetAddress
    override fun getLocalAddress(): InetAddress = delegate.localAddress
    override fun getPort(): Int = delegate.port
    override fun getLocalPort(): Int = delegate.localPort
    override fun getRemoteSocketAddress(): SocketAddress? = delegate.remoteSocketAddress
    override fun getLocalSocketAddress(): SocketAddress? = delegate.localSocketAddress
    override fun getChannel(): SocketChannel? = delegate.channel
    override fun setSoTimeout(timeout: Int) { delegate.soTimeout = timeout }
    override fun getSoTimeout(): Int = delegate.soTimeout
    override fun setTcpNoDelay(on: Boolean) { delegate.tcpNoDelay = on }
    override fun getTcpNoDelay(): Boolean = delegate.tcpNoDelay
    override fun setKeepAlive(on: Boolean) { delegate.keepAlive = on }
    override fun getKeepAlive(): Boolean = delegate.keepAlive
}
