package com.stealthvpn.client.model

enum class BypassMode(val title: String, val description: String) {
    FULL_TUN_ANTIDPI(
        title = "Turbo Total: Todos os Apps (TikTok, Insta, YouTube)",
        description = "Intercepta 100% do tráfego no TUN (IPv4/IPv6), bloqueia QUIC para forçar TLS, blinda DNS via HTTPS :443 e fragmenta SNI de todos os apps — 100% no celular."
    ),
    DNS_ONLY(
        title = "Apenas DNS Blindado (DoH 443)",
        description = "Desbloqueia filtros de DNS mantendo conexões diretas sem fragmentação TCP (menor consumo de bateria)."
    )
}

enum class DohProvider(
    val displayName: String,
    val subtitle: String,
    val bootstrapIps: List<String>,
    val hostHeader: String,
    val path: String = "/dns-query"
) {
    CLOUDFLARE(
        displayName = "Cloudflare 1.1.1.1",
        subtitle = "Ultra-rápido • Sem filtros (IPs alternativos anti-bloqueio)",
        bootstrapIps = listOf("1.1.1.1", "1.0.0.1", "162.159.36.1", "162.159.46.1"),
        hostHeader = "1.1.1.1"
    ),
    GOOGLE(
        displayName = "Google 8.8.8.8",
        subtitle = "Alta compatibilidade global",
        bootstrapIps = listOf("8.8.8.8", "8.8.4.4"),
        hostHeader = "8.8.8.8"
    ),
    QUAD9(
        displayName = "Quad9 9.9.9.9",
        subtitle = "Privacidade + Anti-Phishing",
        bootstrapIps = listOf("9.9.9.9", "149.112.112.112"),
        hostHeader = "9.9.9.9"
    ),
    ADGUARD(
        displayName = "AdGuard DNS",
        subtitle = "Bloqueia anúncios e rastreadores",
        bootstrapIps = listOf("94.140.14.14", "94.140.15.15", "94.140.14.140"),
        hostHeader = "94.140.14.14"
    )
}

enum class DpiSplitStrategy(val title: String, val subtitle: String) {
    TLS_MULTI_SNI_SPLIT(
        title = "Multi-Split TLS + SNI (Mais Forte)",
        subtitle = "Divide o TLS ClientHello em 3 registros TLS válidos (2 bytes + metade do SNI + resto) com pacing TCP"
    ),
    TCP_MULTI_SNI_SPLIT(
        title = "Multi-Split TCP no SNI (Alta Compatibilidade)",
        subtitle = "Mantém o registro TLS intacto e divide em 3 segmentos TCP no meio do SNI"
    ),
    TLS_RECORD_SNI_SPLIT(
        title = "Split Duplo no Registro TLS",
        subtitle = "Divide o ClientHello em 2 registros TLS bem no meio do SNI"
    )
}

enum class SplitTunnelMode(val title: String, val subtitle: String) {
    ALL_APPS(
        title = "Proteger Todos os Apps (Padrão)",
        subtitle = "Passa todos os aplicativos pelo desbloqueio, exceto os marcados para ignorar"
    ),
    EXCLUDE_SELECTED(
        title = "Ignorar Apps Selecionados (Ex.: Bancos / Pix)",
        subtitle = "Apps marcados saem direto pelo Wi-Fi sem passar pela VPN"
    ),
    ONLY_SELECTED(
        title = "Apenas Apps Selecionados (Ex.: Só TikTok/Insta)",
        subtitle = "Somente os apps marcados usam o motor Anti-DPI; o resto do celular fica direto"
    )
}

data class InstalledAppInfo(
    val label: String,
    val packageName: String,
    val isSystemApp: Boolean
)

/**
 * Configuração 100% local no celular — não exige VPS, conta nem servidor próprio.
 */
data class ServerlessConfig(
    val mode: BypassMode = BypassMode.FULL_TUN_ANTIDPI,
    val dohProvider: DohProvider = DohProvider.CLOUDFLARE,
    val autoFailoverDoh: Boolean = true,
    val dpiStrategy: DpiSplitStrategy = DpiSplitStrategy.TLS_MULTI_SNI_SPLIT,
    val blockQuicUdp443: Boolean = true,
    val forceIpv4OverTunnel: Boolean = true,
    val fragmentDohHandshake: Boolean = true,
    val bypassLocalLan: Boolean = true,
    val autoStartOnBoot: Boolean = false,
    val splitTunnelMode: SplitTunnelMode = SplitTunnelMode.ALL_APPS,
    val selectedPackages: Set<String> = emptySet(),
    val logDomains: Boolean = false
)
