package com.stealthvpn.client.vpn

import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.util.Locale
import java.util.concurrent.ThreadLocalRandom

/**
 * Codificador e decodificador binário de mensagens DNS (RFC 1035) para resolução DNS-over-HTTPS (RFC 8484).
 */
object DnsWireCodec {

    const val TYPE_A = 1
    const val TYPE_AAAA = 28
    private const val CLASS_IN = 1

    data class DnsQuestionKey(
        val domain: String,
        val qtype: Int,
        val qclass: Int
    )

    data class ParsedDnsResponse(
        val addresses: List<InetAddress>,
        val ttlSeconds: Long
    )

    /**
     * Constrói uma consulta DNS binária RFC 1035 para um domínio (A ou AAAA).
     */
    fun buildQuery(
        domain: String,
        qtype: Int = TYPE_A,
        txId: Int = ThreadLocalRandom.current().nextInt(1, 0xFFFF)
    ): ByteArray {
        val cleanDomain = domain.trim().trimEnd('.').lowercase(Locale.ROOT)
        require(cleanDomain.isNotEmpty()) { "Domínio DNS vazio" }

        val out = ByteArrayOutputStream(64)
        // Header (12 bytes)
        writeUint16(out, txId)
        writeUint16(out, 0x0100) // Flags: Standard query, Recursion Desired (RD=1)
        writeUint16(out, 1)      // QDCOUNT = 1
        writeUint16(out, 0)      // ANCOUNT = 0
        writeUint16(out, 0)      // NSCOUNT = 0
        writeUint16(out, 0)      // ARCOUNT = 0

        for (label in cleanDomain.split('.')) {
            val labelBytes = label.toByteArray(Charsets.US_ASCII)
            require(labelBytes.size in 1..63) { "Label DNS inválido em '$domain'" }
            out.write(labelBytes.size)
            out.write(labelBytes)
        }
        out.write(0) // Terminador root label

        writeUint16(out, qtype)
        writeUint16(out, CLASS_IN)
        return out.toByteArray()
    }

    /**
     * Extrai o domínio e tipo consultado na seção Question de um pacote DNS binário.
     */
    fun extractQuestionKey(wire: ByteArray): DnsQuestionKey? {
        if (wire.size < 17) return null
        val qdCount = readUint16(wire, 4)
        if (qdCount < 1) return null

        val (name, nextOffset) = readDnsName(wire, 12) ?: return null
        if (nextOffset + 4 > wire.size) return null

        val qtype = readUint16(wire, nextOffset)
        val qclass = readUint16(wire, nextOffset + 2)
        return DnsQuestionKey(
            domain = name.lowercase(Locale.ROOT),
            qtype = qtype,
            qclass = qclass
        )
    }

    /**
     * Reescreve os 2 primeiros bytes (Transaction ID) de uma resposta DNS em cache
     * para coincidir exatamente com o ID aguardado pelo cliente.
     */
    fun cloneWithTransactionId(cachedResponse: ByteArray, requestQuery: ByteArray): ByteArray {
        val copy = cachedResponse.copyOf()
        if (copy.size >= 2 && requestQuery.size >= 2) {
            copy[0] = requestQuery[0]
            copy[1] = requestQuery[1]
        }
        return copy
    }

    /**
     * Gera uma resposta DNS sintética NOERROR com 0 respostas (ANCOUNT=0) preservando a Question original.
     * Usado para consultas AAAA quando forceIpv4OverTunnel está ativo, fazendo apps como TikTok
     * conectarem instantaneamente em IPv4 pelo motor Anti-DPI sem tentar vazar por IPv6.
     */
    fun buildEmptyNoErrorResponse(requestQuery: ByteArray): ByteArray? {
        if (requestQuery.size < 17) return null
        val (_, afterQuestionName) = readDnsName(requestQuery, 12) ?: return null
        val questionEnd = afterQuestionName + 4
        if (questionEnd > requestQuery.size) return null

        val resp = ByteArray(questionEnd)
        // Copia TXID
        resp[0] = requestQuery[0]
        resp[1] = requestQuery[1]
        // Flags: QR=1 (Response), RD preservado, RA=1, RCODE=0 (NOERROR)
        resp[2] = (0x80 or (requestQuery[2].toInt() and 0x01)).toByte()
        resp[3] = 0x80.toByte()
        // QDCOUNT = 1, ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
        resp[4] = 0x00
        resp[5] = 0x01
        // Copia seção Question original
        System.arraycopy(requestQuery, 12, resp, 12, questionEnd - 12)
        return resp
    }

    /**
     * Extrai os IPs (A / AAAA) e o menor TTL da seção Answer de uma resposta DNS binária.
     */
    fun parseAnswers(wire: ByteArray): ParsedDnsResponse {
        if (wire.size < 12) return ParsedDnsResponse(emptyList(), 60L)

        val rcode = wire[3].toInt() and 0x0F
        if (rcode != 0) return ParsedDnsResponse(emptyList(), 15L)

        val qdCount = readUint16(wire, 4)
        val anCount = readUint16(wire, 6)
        var offset = 12

        // Pula seção Question
        repeat(qdCount) {
            val (_, afterName) = readDnsName(wire, offset) ?: return ParsedDnsResponse(emptyList(), 30L)
            offset = afterName + 4
            if (offset > wire.size) return ParsedDnsResponse(emptyList(), 30L)
        }

        val addresses = mutableListOf<InetAddress>()
        var minTtl = 300L

        repeat(anCount) {
            val (_, afterName) = readDnsName(wire, offset) ?: return@repeat
            offset = afterName
            if (offset + 10 > wire.size) return ParsedDnsResponse(addresses, minTtl.coerceIn(15L, 600L))

            val rrType = readUint16(wire, offset)
            val rrClass = readUint16(wire, offset + 2)
            val ttl = readUint32(wire, offset + 4)
            val rdLength = readUint16(wire, offset + 8)
            offset += 10

            if (offset + rdLength > wire.size) return ParsedDnsResponse(addresses, minTtl.coerceIn(15L, 600L))

            if (rrClass == CLASS_IN) {
                if ((rrType == TYPE_A && rdLength == 4) || (rrType == TYPE_AAAA && rdLength == 16)) {
                    val addrBytes = wire.copyOfRange(offset, offset + rdLength)
                    runCatching { InetAddress.getByAddress(addrBytes) }.getOrNull()?.let {
                        addresses.add(it)
                        if (ttl in 1 until minTtl) {
                            minTtl = ttl
                        }
                    }
                }
            }
            offset += rdLength
        }

        return ParsedDnsResponse(
            addresses = addresses,
            ttlSeconds = minTtl.coerceIn(15L, 600L)
        )
    }

    private fun readDnsName(wire: ByteArray, startOffset: Int): Pair<String, Int>? {
        val labels = mutableListOf<String>()
        var pos = startOffset
        var nextOffsetAfterName = -1
        var jumps = 0

        while (pos < wire.size && jumps < 16) {
            val len = wire[pos].toInt() and 0xFF
            when {
                len == 0 -> {
                    if (nextOffsetAfterName == -1) {
                        nextOffsetAfterName = pos + 1
                    }
                    return labels.joinToString(".") to nextOffsetAfterName
                }

                (len and 0xC0) == 0xC0 -> {
                    if (pos + 1 >= wire.size) return null
                    if (nextOffsetAfterName == -1) {
                        nextOffsetAfterName = pos + 2
                    }
                    val pointer = ((len and 0x3F) shl 8) or (wire[pos + 1].toInt() and 0xFF)
                    if (pointer >= wire.size) return null
                    pos = pointer
                    jumps++
                }

                len <= 63 -> {
                    if (pos + 1 + len > wire.size) return null
                    labels.add(String(wire, pos + 1, len, Charsets.US_ASCII))
                    pos += 1 + len
                }

                else -> return null
            }
        }
        return null
    }

    private fun writeUint16(out: ByteArrayOutputStream, value: Int) {
        out.write((value ushr 8) and 0xFF)
        out.write(value and 0xFF)
    }

    private fun readUint16(buf: ByteArray, pos: Int): Int {
        return ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
    }

    private fun readUint32(buf: ByteArray, pos: Int): Long {
        return ((buf[pos].toLong() and 0xFF) shl 24) or
            ((buf[pos + 1].toLong() and 0xFF) shl 16) or
            ((buf[pos + 2].toLong() and 0xFF) shl 8) or
            (buf[pos + 3].toLong() and 0xFF)
    }
}
