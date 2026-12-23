# StealthVPN Local v3.0 — VPN Anti-Bloqueio 100% no Celular (Sem Servidor)

Aplicativo Android nativo (**Kotlin + `android.net.VpnService` + Jetpack Compose Material 3**) que contorna bloqueios de DNS, filtros de SNI e inspeção profunda de pacotes (**DPI**) em redes Wi-Fi **100% localmente dentro do celular**, sem precisar alugar VPS, criar conta ou usar servidores intermediários.

[![Download APK v3.0.0](https://img.shields.io/badge/Download_APK-v3.0.0_Turbo-10B981?style=for-the-badge&logo=android)](https://github.com/daumi935/stealth-vpn/raw/main/releases/StealthVPN-v3.0-Turbo.apk)

---

## Principais Recursos (v3.0 Turbo)

- **100% Sem Servidor (Serverless On-Device):** Todo o processamento acontece dentro do Android mantendo 100% da velocidade original da internet e ping nativo.
- **Interceptação Layer-3 Completa (`TunTcpEngine` + `TunUdpRelay`):** Funciona em **todos os aplicativos**, incluindo apps com motores de rede nativos que ignoram proxy HTTP do sistema (**TikTok / TTNet**, **Instagram**, **YouTube / Cronet**, **WhatsApp**, navegadores e jogos).
- **Multi-Split TLS + SNI Anti-DPI (`AntiDpiEngine`):** Localiza a extensão `server_name` (`SNI`) dentro do `TLS ClientHello` e divide o pacote em **3 registros TLS RFC-válidos** (ou 3 segmentos TCP com micro-pacing de `1 ms`), impedindo que firewalls DPI identifiquem e bloqueiem o domínio acessado.
- **Queda Instantânea de QUIC (`UDP/443`) para TLS TCP:** Responde pacotes `UDP/443` com `ICMP Port Unreachable` imediato (`< 2 ms`), forçando TikTok, YouTube e Instagram a migrarem instantaneamente para `TCP/TLS 443` onde o motor Anti-DPI atua.
- **DNS-over-HTTPS (DoH) com Pool TLS Keep-Alive (`DohResolver`):** Conecta direto por IP na porta `443` (Cloudflare `1.1.1.1`, Google `8.8.8.8`, Quad9 `9.9.9.9` e AdGuard `94.140.14.14` com bloqueio de anúncios), validando certificados `X.509 IP-SAN` sem expor SNI, com pool `HTTP/1.1 Keep-Alive` e cache LRU de 1024 entradas.
- **Blindagem contra Vazamento IPv6:** Captura rotas IPv6 e responde consultas `AAAA` sinteticamente quando em modo IPv4-Only para impedir vazamento pelo DNS/firewall IPv6 do roteador Wi-Fi.
- **Filtro por Aplicativo (Split Tunneling):** Escolha entre proteger todos os apps, ignorar apps específicos (ex.: apps de banco / Pix) ou ativar apenas em apps selecionados (ex.: só TikTok e Instagram).
- **Botão Rápido na Central de Controle (`StealthTileService`):** Ligue ou desligue o desbloqueio com 1 toque direto pela barra de notificações do Android.
- **Liberação de Rede Local (LAN Bypass) & Auto-Boot:** Continue usando Smart TV, Chromecast e impressoras `192.168.x.x` na mesma rede Wi-Fi, com opção de iniciar automaticamente ao ligar o celular.

---

## Arquitetura Técnica

```text
[Apps do Android: TikTok, Instagram, YouTube, Chrome, Jogos]
                       │
                       ▼
        Interface TUN Virtual (MTU 1400)
   ┌───────────────────┼────────────────────┐
   │ UDP :53 (DNS)     │ UDP :443 (QUIC)    │ TCP (Todas as Portas)
   ▼                   ▼                    ▼
DohResolver       ICMP Unreachable     TunTcpEngine (Layer-3 User-Space TCP)
(Pool Keep-Alive   (<2ms fallback           │
 TLS :443 direto    p/ TLS TCP)             ▼
 por IP + Cache)                       AntiDpiEngine (Multi-Split 3x TLS/SNI)
   │                                        │
   └───────────────────┬────────────────────┘
                       ▼
      Sockets Protegidos (bind + VpnService.protect)
                       │
                       ▼
         Internet Direta na Velocidade Máxima
```

---

## Instalação Rápida (APK Pronto)

1. Acesse a aba **[Releases](../../releases/latest)** deste repositório e baixe o arquivo **`StealthVPN-v3.0-Turbo.apk`**.
2. Instale no seu Android (Android 8.0 / API 26 ou superior).
3. Abra o **StealthVPN Local v3.0**, mantenha o modo **"Turbo Total: Todos os Apps"** selecionado e toque em **CONECTAR**.
4. *(Opcional)* Toque em **"Autoteste"** no canto superior direito para validar ao vivo o desbloqueio no TikTok, Instagram e YouTube.

---

## Como Compilar o Código-Fonte

Pré-requisitos: **JDK 17+** e **Android SDK (API 35)**.

```bash
cd android-app
./gradlew testDebugUnitTest assembleRelease
```

O APK compilado será gerado em:
`android-app/app/build/outputs/apk/release/app-release.apk`

---

## Estrutura do Código (`android-app/app/src/main/java/com/stealthvpn/client/`)

- `vpn/StealthVpnService.kt` — Serviço principal `VpnService`, roteamento TUN IPv4/IPv6, Split Tunneling por app, LAN Bypass e telemetria em tempo real.
- `vpn/TunTcpEngine.kt` — Pilha TCP Layer-3 em espaço de usuário com controle de janela e sockets protegidos.
- `vpn/AntiDpiEngine.kt` — Parser de `TLS ClientHello` / `SNI` e motor Multi-Split de registros TLS e segmentos TCP.
- `vpn/DohResolver.kt` — Cliente DNS-over-HTTPS RFC 8484 com pool de conexões TLS Keep-Alive, failover automático e verificação `X.509 IP-SAN`.
- `vpn/PacketCodec.kt` — Codificador/decodificador binário RFC de pacotes IPv4, IPv6, TCP, UDP, ICMPv4 e ICMPv6.
- `vpn/TunUdpRelay.kt` — Relay NAT UDP para chamadas de voz/vídeo, jogos, STUN e NTP.
- `vpn/StealthTileService.kt` — Botão rápido (Quick Settings Tile) na barra de status do Android.
- `vpn/BootAutoStartReceiver.kt` — Reconexão automática na inicialização do sistema (`BOOT_COMPLETED`).
- `ui/VpnMainScreen.kt` — Interface completa em Jetpack Compose Material 3 com velocímetro ao vivo e seletor de apps.

---

> **Aviso de Uso Responsável:** Ferramenta desenvolvida para privacidade de DNS e contorno de bloqueios arbitrários de camada de aplicação (DNS/SNI) em redes Wi-Fi nas quais o usuário já possui acesso autorizado.
