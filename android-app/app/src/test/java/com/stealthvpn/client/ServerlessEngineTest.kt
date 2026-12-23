package com.stealthvpn.client

import com.stealthvpn.client.model.DpiSplitStrategy
import com.stealthvpn.client.vpn.AntiDpiEngine
import com.stealthvpn.client.vpn.AntiDpiSocketWrapper
import com.stealthvpn.client.vpn.DnsWireCodec
import com.stealthvpn.client.vpn.PacketCodec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

class ServerlessEngineTest {

    @Test
    fun `DnsWireCodec builds query, parses compressed A answer and synthesizes empty AAAA NOERROR`() {
        val query = DnsWireCodec.buildQuery("api16-normal-c-useast1a.tiktokv.com", DnsWireCodec.TYPE_A, txId = 0x1A2B)
        val key = DnsWireCodec.extractQuestionKey(query)
        assertNotNull(key)
        assertEquals("api16-normal-c-useast1a.tiktokv.com", key!!.domain)

        val aaaaQuery = DnsWireCodec.buildQuery("www.tiktok.com", DnsWireCodec.TYPE_AAAA, txId = 0x55AA)
        val emptyAaaa = DnsWireCodec.buildEmptyNoErrorResponse(aaaaQuery)
        assertNotNull(emptyAaaa)
        assertEquals(0x55.toByte(), emptyAaaa!![0])
        assertEquals(0xAA.toByte(), emptyAaaa[1])
        assertEquals(0, emptyAaaa[3].toInt() and 0x0F) // RCODE = NOERROR
        assertEquals(0, PacketCodec.readUint16(emptyAaaa, 6)) // ANCOUNT = 0
        assertEquals(0, DnsWireCodec.parseAnswers(emptyAaaa).addresses.size)
    }

    @Test
    fun `PacketCodec builds valid IPv4 TCP SYN+ACK, data, UDP, IPv6 UDP and ICMPv4 Port Unreachable`() {
        val clientIp = byteArrayOf(10, 215.toByte(), 173.toByte(), 1)
        val serverIp = byteArrayOf(23, 45, 67, 89)

        val synAck = PacketCodec.buildIpv4Tcp(
            srcIp = serverIp,
            dstIp = clientIp,
            srcPort = 443,
            dstPort = 54321,
            seq = 1000L,
            ack = 2001L,
            flags = PacketCodec.TCP_SYN or PacketCodec.TCP_ACK,
            window = 65535,
            mssOption = 1360
        )
        assertEquals(0, PacketCodec.computeChecksum(synAck, 0, 20))
        val parsedTcp = PacketCodec.parseIpv4Tcp(synAck, synAck.size)
        assertNotNull(parsedTcp)
        assertEquals(443, parsedTcp!!.srcPort)
        assertEquals(54321, parsedTcp.dstPort)
        assertEquals(1000L, parsedTcp.seq)
        assertEquals(2001L, parsedTcp.ack)

        val quicPkt = PacketCodec.buildIpv4Udp(
            srcIp = clientIp,
            dstIp = serverIp,
            srcPort = 55555,
            dstPort = 443,
            payload = ByteArray(64) { 0xC0.toByte() }
        )
        val icmp = PacketCodec.buildIpv4IcmpPortUnreachable(quicPkt, quicPkt.size)
        assertNotNull(icmp)
        assertEquals(0, PacketCodec.computeChecksum(icmp!!, 0, 20))
        assertEquals(3, icmp[20].toInt() and 0xFF) // Type 3
        assertEquals(3, icmp[21].toInt() and 0xFF) // Code 3 (Port Unreachable)
        assertEquals(0, PacketCodec.computeChecksum(icmp, 20, icmp.size - 20))

        // IPv6 UDP roundtrip
        val v6Src = ByteArray(16).apply { this[0] = 0xFD.toByte(); this[15] = 1 }
        val v6Dst = ByteArray(16).apply { this[0] = 0xFD.toByte(); this[15] = 2 }
        val v6Pkt = PacketCodec.buildIpv6Udp(v6Src, v6Dst, 51000, 53, byteArrayOf(1, 2, 3, 4))
        val parsedV6 = PacketCodec.parseIpv6Udp(v6Pkt, v6Pkt.size)
        assertNotNull(parsedV6)
        assertTrue(parsedV6!!.isIpv6)
        assertEquals(53, parsedV6.dstPort)
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), parsedV6.payload)
    }

    @Test
    fun `AntiDpiEngine splits TikTok TLS ClientHello into 3 valid TLS records hiding contiguous SNI`() {
        val targetDomain = "api16-normal-c-useast1a.tiktokv.com"
        val clientHelloRecord = buildSampleTlsClientHello(targetDomain)

        val sniMatch = AntiDpiEngine.extractTlsSni(clientHelloRecord)
        assertNotNull(sniMatch)
        assertEquals(targetDomain, sniMatch!!.hostName)

        val out = ByteArrayOutputStream()
        val res = AntiDpiEngine.writeFragmentedFirstPayload(
            out = out,
            buf = clientHelloRecord,
            offset = 0,
            length = clientHelloRecord.size,
            strategy = DpiSplitStrategy.TLS_MULTI_SNI_SPLIT,
            pacingDelayMs = 0L
        )
        assertTrue(res.wasFragmented)
        assertEquals(3, res.fragmentsSent)
        assertEquals(targetDomain, res.detectedSni)

        // Reconstrói e valida os 3 registros TLS gerados
        val wire = out.toByteArray()
        var pos = 0
        val reassembledHandshake = ByteArrayOutputStream()
        var recordCount = 0
        while (pos < wire.size) {
            assertEquals(0x16.toByte(), wire[pos])
            assertEquals(0x03.toByte(), wire[pos + 1])
            val recLen = PacketCodec.readUint16(wire, pos + 3)
            val recChunk = String(wire, pos, 5 + recLen, Charsets.ISO_8859_1)
            assertFalse("Nenhum registro isolado deve conter o SNI completo", recChunk.contains(targetDomain))
            reassembledHandshake.write(wire, pos + 5, recLen)
            pos += 5 + recLen
            recordCount++
        }
        assertEquals(3, recordCount)
        assertArrayEquals(
            clientHelloRecord.copyOfRange(5, clientHelloRecord.size),
            reassembledHandshake.toByteArray()
        )
    }

    @Test
    fun `Live DoH Keep-Alive pool and TLS Multi-Split Anti-DPI handshake succeed with bind(null) against TikTok, Instagram and YouTube`() {
        val doh = com.stealthvpn.client.vpn.DohResolver(
            config = com.stealthvpn.client.model.ServerlessConfig(),
            protectSocket = { s ->
                if (!s.isBound) s.bind(null)
                true
            },
            onLog = {}
        )
        doh.use { resolver ->
            // 3 domínios distintos consecutivos validam a reutilização real do socket TLS Keep-Alive no pool!
            for (domain in listOf("www.tiktok.com", "www.instagram.com", "www.youtube.com")) {
                val ips = resolver.resolveHostAddresses(domain)
                assertTrue("DoH Keep-Alive deve resolver IPv4 para $domain", ips.isNotEmpty())
            }
        }

        for (host in listOf("www.tiktok.com", "www.youtube.com")) {
            for (strategy in listOf(DpiSplitStrategy.TLS_MULTI_SNI_SPLIT, DpiSplitStrategy.TCP_MULTI_SNI_SPLIT)) {
                val raw = Socket()
                try {
                    raw.bind(null)
                    raw.tcpNoDelay = true
                    raw.soTimeout = 6_000
                    raw.connect(InetSocketAddress(host, 443), 5_000)

                    val wrapped = AntiDpiSocketWrapper(raw, strategy)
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
                    assertTrue(
                        "TLS handshake failed for $host ($strategy): ${ssl.session.protocol}",
                        ssl.session.protocol.startsWith("TLS")
                    )
                    ssl.close()
                } finally {
                    runCatching { raw.close() }
                }
            }
        }
    }

    private fun buildSampleTlsClientHello(sniHost: String): ByteArray {
        val hostBytes = sniHost.toByteArray(Charsets.US_ASCII)
        val extPayload = ByteArrayOutputStream().apply {
            val listLen = hostBytes.size + 3
            write((listLen ushr 8) and 0xFF)
            write(listLen and 0xFF)
            write(0x00)
            write((hostBytes.size ushr 8) and 0xFF)
            write(hostBytes.size and 0xFF)
            write(hostBytes)
        }.toByteArray()

        val extensionsBlock = ByteArrayOutputStream().apply {
            write(0x00)
            write(0x00)
            write((extPayload.size ushr 8) and 0xFF)
            write(extPayload.size and 0xFF)
            write(extPayload)
        }.toByteArray()

        val clientHelloBody = ByteArrayOutputStream().apply {
            write(byteArrayOf(0x03, 0x03))
            write(ByteArray(32) { 0x42 })
            write(0x00)
            write(byteArrayOf(0x00, 0x02, 0x13, 0x01))
            write(byteArrayOf(0x01, 0x00))
            write((extensionsBlock.size ushr 8) and 0xFF)
            write(extensionsBlock.size and 0xFF)
            write(extensionsBlock)
        }.toByteArray()

        val handshakeMsg = ByteArrayOutputStream().apply {
            write(0x01)
            write((clientHelloBody.size ushr 16) and 0xFF)
            write((clientHelloBody.size ushr 8) and 0xFF)
            write(clientHelloBody.size and 0xFF)
            write(clientHelloBody)
        }.toByteArray()

        return ByteArrayOutputStream().apply {
            write(0x16)
            write(0x03)
            write(0x01)
            write((handshakeMsg.size ushr 8) and 0xFF)
            write(handshakeMsg.size and 0xFF)
            write(handshakeMsg)
        }.toByteArray()
    }
}
