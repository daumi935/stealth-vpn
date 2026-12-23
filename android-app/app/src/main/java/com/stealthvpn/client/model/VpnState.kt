package com.stealthvpn.client.model

enum class ConnectionStatus {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    ERROR
}

data class VpnTelemetryState(
    val status: ConnectionStatus = ConnectionStatus.DISCONNECTED,
    val statusDetail: String = "Pronto — motor 100% no celular (TikTok, Insta, YouTube)",
    val activeEngineLabel: String = "Desativado",
    val activeDohProviderName: String = "—",
    val activeTcpSessions: Int = 0,
    val quicBlockedCount: Long = 0L,
    val dohLatencyMs: Long? = null,
    val dnsQueriesResolved: Long = 0L,
    val dnsCacheHits: Long = 0L,
    val dpiConnectionsFragmented: Long = 0L,
    val bytesIn: Long = 0L,
    val bytesOut: Long = 0L,
    val downloadSpeedBps: Long = 0L,
    val uploadSpeedBps: Long = 0L,
    val recentDomains: List<String> = emptyList(),
    val connectedSinceEpochMs: Long? = null,
    val logs: List<String> = emptyList()
)
