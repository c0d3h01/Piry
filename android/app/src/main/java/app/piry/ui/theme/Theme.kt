package app.piry.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.TextUnit
import app.piry.ui.theme.PiryTokens as T

/**
 * The tactical console look (docs/decisions.md D37) on Material 3: a dark slate scheme with
 * amber controls. Every value comes from the generated [PiryTokens]. Text sizes step up one
 * size from desktop because a phone is read closer to arm's length than a monitor's pixels.
 */
@Composable
fun PiryTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = Colors, typography = Type, shapes = Corners, content = content)
}

private val Colors = darkColorScheme(
    primary = T.colorAccent,
    onPrimary = T.colorOnAccent,
    primaryContainer = T.colorAccentDim,
    onPrimaryContainer = T.colorOnAccentDim,
    secondary = T.colorInfo,
    onSecondary = T.colorBg,
    tertiary = T.colorOk,
    onTertiary = T.colorBg,
    background = T.colorBg,
    onBackground = T.colorText,
    surface = T.colorPanel,
    onSurface = T.colorText,
    surfaceVariant = T.colorRaised,
    onSurfaceVariant = T.colorMuted,
    surfaceContainerLowest = T.colorWell,
    surfaceContainerLow = T.colorBg,
    surfaceContainer = T.colorPanel,
    surfaceContainerHigh = T.colorRaised,
    surfaceContainerHighest = T.colorHover,
    inverseSurface = T.colorText,
    inverseOnSurface = T.colorBg,
    outline = T.colorControlLine,
    outlineVariant = T.colorLine,
    error = T.colorBad,
    onError = T.colorBg,
    errorContainer = T.colorBadBg,
    onErrorContainer = T.colorBad,
    scrim = T.colorScrim,
)

private fun sans(size: TextUnit, weight: FontWeight = T.fontWeightRegular) =
    TextStyle(fontFamily = T.fontFamilySans, fontSize = size, fontWeight = weight, lineHeight = T.fontLineHeightBase)

private val Type = Typography(
    headlineLarge = sans(T.fontSizeCode, T.fontWeightSemibold),
    headlineMedium = sans(T.fontSize3xl, T.fontWeightSemibold),
    headlineSmall = sans(T.fontSize2xl, T.fontWeightSemibold),
    titleLarge = sans(T.fontSize3xl, T.fontWeightSemibold),
    titleMedium = sans(T.fontSizeXl, T.fontWeightSemibold),
    titleSmall = sans(T.fontSizeLg, T.fontWeightSemibold),
    bodyLarge = sans(T.fontSizeXl),
    bodyMedium = sans(T.fontSizeLg),
    bodySmall = sans(T.fontSizeBase),
    labelLarge = sans(T.fontSizeLg, T.fontWeightMedium),
    labelMedium = sans(T.fontSizeBase, T.fontWeightMedium),
    labelSmall = sans(T.fontSizeMd, T.fontWeightMedium),
)

private val Corners = Shapes(
    extraSmall = RoundedCornerShape(T.radiusSm),
    small = RoundedCornerShape(T.radiusMd),
    medium = RoundedCornerShape(T.radiusMd),
    large = RoundedCornerShape(T.radiusMd),
    extraLarge = RoundedCornerShape(T.radiusMd),
)

/** Monospaced data: values, codes, counts, the status strip. */
object Mono {
    fun style(size: TextUnit = T.fontSizeLg, weight: FontWeight = T.fontWeightRegular) =
        TextStyle(fontFamily = T.fontFamilyMono, fontSize = size, fontWeight = weight, lineHeight = T.fontLineHeightBase)
}
