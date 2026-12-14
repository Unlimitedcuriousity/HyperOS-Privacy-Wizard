package io.github.hyperos.privacywizard.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

object WizardPalette {
    val PaperBg = Color(0xFFF5F1E7)
    val CardWhite = Color(0xFFFFFFFF)
    val CardSubtle = Color(0xFFF8F6F0)
    val BorderWarm = Color(0xFFE1DCD0)
    val InkPrimary = Color(0xFF17191E)
    val InkMuted = Color(0xFF5A5E68)
    val PineGreen = Color(0xFF1D7558)
    val PineSoft = Color(0xFFEAF5F0)
    val Terracotta = Color(0xFFD94E28)
    val TerracottaSoft = Color(0xFFFDF0EC)
    val Cobalt = Color(0xFF2457A6)
    val CobaltSoft = Color(0xFFEDF3FC)
    val Amber = Color(0xFFB86B14)
    val AmberSoft = Color(0xFFFBF3E6)

    // Dark palette
    val DarkBg = Color(0xFF121418)
    val DarkCard = Color(0xFF1B1F26)
    val DarkSubtle = Color(0xFF232832)
    val DarkBorder = Color(0xFF2E3440)
    val DarkInk = Color(0xFFF0EFEA)
    val DarkMuted = Color(0xFFA0A6B4)
    val PineDark = Color(0xFF4CC69A)
    val TerracottaDark = Color(0xFFFF865C)
    val CobaltDark = Color(0xFF7CB3FF)
}

private val LightColors = lightColorScheme(
    primary = WizardPalette.PineGreen,
    onPrimary = Color.White,
    primaryContainer = WizardPalette.PineSoft,
    onPrimaryContainer = WizardPalette.PineGreen,
    secondary = WizardPalette.Terracotta,
    onSecondary = Color.White,
    secondaryContainer = WizardPalette.TerracottaSoft,
    onSecondaryContainer = WizardPalette.Terracotta,
    tertiary = WizardPalette.Cobalt,
    onTertiary = Color.White,
    tertiaryContainer = WizardPalette.CobaltSoft,
    onTertiaryContainer = WizardPalette.Cobalt,
    background = WizardPalette.PaperBg,
    onBackground = WizardPalette.InkPrimary,
    surface = WizardPalette.CardWhite,
    onSurface = WizardPalette.InkPrimary,
    surfaceVariant = WizardPalette.CardSubtle,
    onSurfaceVariant = WizardPalette.InkMuted,
    outline = WizardPalette.BorderWarm,
    outlineVariant = WizardPalette.BorderWarm,
    error = WizardPalette.Terracotta,
    onError = Color.White
)

private val DarkColors = darkColorScheme(
    primary = WizardPalette.PineDark,
    onPrimary = Color(0xFF0A261B),
    primaryContainer = Color(0xFF143A2C),
    onPrimaryContainer = WizardPalette.PineDark,
    secondary = WizardPalette.TerracottaDark,
    onSecondary = Color(0xFF331107),
    secondaryContainer = Color(0xFF3B1A10),
    onSecondaryContainer = WizardPalette.TerracottaDark,
    tertiary = WizardPalette.CobaltDark,
    onTertiary = Color(0xFF0B2040),
    tertiaryContainer = Color(0xFF162C4D),
    onTertiaryContainer = WizardPalette.CobaltDark,
    background = WizardPalette.DarkBg,
    onBackground = WizardPalette.DarkInk,
    surface = WizardPalette.DarkCard,
    onSurface = WizardPalette.DarkInk,
    surfaceVariant = WizardPalette.DarkSubtle,
    onSurfaceVariant = WizardPalette.DarkMuted,
    outline = WizardPalette.DarkBorder,
    outlineVariant = WizardPalette.DarkBorder,
    error = WizardPalette.TerracottaDark,
    onError = Color(0xFF331107)
)

@Composable
fun WizardTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        content = content
    )
}
