package com.stealthvpn.client.data

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import com.stealthvpn.client.model.BypassMode
import com.stealthvpn.client.model.DohProvider
import com.stealthvpn.client.model.DpiSplitStrategy
import com.stealthvpn.client.model.InstalledAppInfo
import com.stealthvpn.client.model.ServerlessConfig
import com.stealthvpn.client.model.SplitTunnelMode

class ConfigRepository(private val context: Context) {

    private val prefs = context.getSharedPreferences("stealthvpn_serverless_v2_prefs", Context.MODE_PRIVATE)

    fun loadConfig(): ServerlessConfig {
        val modeName = prefs.getString("bypass_mode", BypassMode.FULL_TUN_ANTIDPI.name)
        val providerName = prefs.getString("doh_provider", DohProvider.CLOUDFLARE.name)
        val strategyName = prefs.getString("dpi_strategy", DpiSplitStrategy.TLS_MULTI_SNI_SPLIT.name)
        val splitModeName = prefs.getString("split_tunnel_mode", SplitTunnelMode.ALL_APPS.name)
        val savedPkgs = prefs.getStringSet("selected_packages", emptySet())?.toSet() ?: emptySet()

        return ServerlessConfig(
            mode = runCatching { BypassMode.valueOf(modeName!!) }.getOrDefault(BypassMode.FULL_TUN_ANTIDPI),
            dohProvider = runCatching { DohProvider.valueOf(providerName!!) }.getOrDefault(DohProvider.CLOUDFLARE),
            autoFailoverDoh = prefs.getBoolean("auto_failover_doh", true),
            dpiStrategy = runCatching { DpiSplitStrategy.valueOf(strategyName!!) }.getOrDefault(DpiSplitStrategy.TLS_MULTI_SNI_SPLIT),
            blockQuicUdp443 = prefs.getBoolean("block_quic_udp443", true),
            forceIpv4OverTunnel = prefs.getBoolean("force_ipv4_over_tunnel", true),
            fragmentDohHandshake = prefs.getBoolean("fragment_doh_handshake", true),
            bypassLocalLan = prefs.getBoolean("bypass_local_lan", true),
            autoStartOnBoot = prefs.getBoolean("auto_start_on_boot", false),
            splitTunnelMode = runCatching { SplitTunnelMode.valueOf(splitModeName!!) }.getOrDefault(SplitTunnelMode.ALL_APPS),
            selectedPackages = savedPkgs,
            logDomains = prefs.getBoolean("log_domains", false)
        )
    }

    fun saveConfig(config: ServerlessConfig) {
        prefs.edit()
            .putString("bypass_mode", config.mode.name)
            .putString("doh_provider", config.dohProvider.name)
            .putBoolean("auto_failover_doh", config.autoFailoverDoh)
            .putString("dpi_strategy", config.dpiStrategy.name)
            .putBoolean("block_quic_udp443", config.blockQuicUdp443)
            .putBoolean("force_ipv4_over_tunnel", config.forceIpv4OverTunnel)
            .putBoolean("fragment_doh_handshake", config.fragmentDohHandshake)
            .putBoolean("bypass_local_lan", config.bypassLocalLan)
            .putBoolean("auto_start_on_boot", config.autoStartOnBoot)
            .putString("split_tunnel_mode", config.splitTunnelMode.name)
            .putStringSet("selected_packages", config.selectedPackages.toSet())
            .putBoolean("log_domains", config.logDomains)
            .apply()
    }

    fun isLastDesiredActive(): Boolean = prefs.getBoolean("last_desired_active", false)

    fun setLastDesiredActive(active: Boolean) {
        prefs.edit().putBoolean("last_desired_active", active).apply()
    }

    /**
     * Lista os aplicativos com ícone de launcher instalados no celular (excluindo o próprio StealthVPN),
     * colocando apps populares (TikTok, Instagram, YouTube, WhatsApp, Bancos, Navegadores) em ordem alfabética.
     */
    fun queryLaunchableApps(): List<InstalledAppInfo> {
        val pm = context.packageManager
        val selfPkg = context.packageName
        val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val activities = runCatching { pm.queryIntentActivities(launcherIntent, 0) }.getOrDefault(emptyList())

        val seen = HashSet<String>()
        val result = ArrayList<InstalledAppInfo>(activities.size)

        for (resolveInfo in activities) {
            val appInfo = resolveInfo.activityInfo?.applicationInfo ?: continue
            val pkg = appInfo.packageName ?: continue
            if (pkg == selfPkg || !seen.add(pkg)) continue

            val label = runCatching { appInfo.loadLabel(pm).toString().trim() }
                .getOrDefault(pkg)
                .ifEmpty { pkg }
            val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0

            result.add(
                InstalledAppInfo(
                    label = label,
                    packageName = pkg,
                    isSystemApp = isSystem
                )
            )
        }

        return result.sortedWith(
            compareBy<InstalledAppInfo> { it.isSystemApp }
                .thenBy { it.label.lowercase() }
        )
    }
}
