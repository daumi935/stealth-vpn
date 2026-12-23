package com.stealthvpn.client.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

val ObsidianBg = Color(0xFF070B14)
val SlateCard = Color(0xFF111827)
val SlateCardBorder = Color(0xFF1F2937)
val EmeraldAccent = Color(0xFF10B981)
val CyanAccent = Color(0xFF06B6D4)
val AmberWarning = Color(0xFFF59E0B)
val CoralError = Color(0xFFEF4444)
val TextPrimary = Color(0xFFF8FAFC)
val TextMuted = Color(0xFF94A3B8)

private val StealthDarkColorScheme = darkColorScheme(
    primary = EmeraldAccent,
    onPrimary = Color(0xFF022C22),
    secondary = CyanAccent,
    onSecondary = Color(0xFF083344),
    background = ObsidianBg,
    onBackground = TextPrimary,
    surface = SlateCard,
    onSurface = TextPrimary,
    surfaceVariant = Color(0xFF1E293B),
    onSurfaceVariant = TextMuted,
    error = CoralError
)

@Composable
fun StealthVpnTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = StealthDarkColorScheme,
        content = content
    )
}
