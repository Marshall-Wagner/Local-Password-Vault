package com.localpasswordvault.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.Density
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import com.localpasswordvault.core.bool
import com.localpasswordvault.core.num
import com.localpasswordvault.core.str

/** Appearance preferences (stored on the phone, not in the vault). Defaults match the Windows app. */
data class Appearance(
    val theme: String = "midnight",
    val accent: String = "",
    val background: String = "",
    val font: String = "default", // default | sans | serif | monospace
    val textScale: Float = 1.0f,
    val highlightWeak: Boolean = true,
) {
    fun toJson(): JsonObject = buildJsonObject {
        put("theme", theme); put("accent", accent); put("background", background)
        put("font", font); put("text_scale", textScale); put("highlight_weak", highlightWeak)
    }

    companion object {
        val FONTS = linkedMapOf("default" to "Phone default", "sans" to "Sans serif", "serif" to "Serif",
                                "monospace" to "Monospace")

        fun fromJson(obj: JsonObject?): Appearance {
            val d = Appearance()
            if (obj == null) return d
            return Appearance(
                theme = obj.str("theme")?.takeIf { it in THEME_CHOICES } ?: d.theme,
                accent = obj.str("accent")?.takeIf { validColor(it) }?.lowercase() ?: "",
                background = obj.str("background")?.takeIf { validColor(it) }?.lowercase() ?: "",
                font = obj.str("font")?.takeIf { it in FONTS } ?: d.font,
                textScale = (obj.num("text_scale") ?: 1.0).toFloat().coerceIn(0.8f, 1.6f),
                highlightWeak = obj.bool("highlight_weak") ?: true,
            )
        }
    }
}

fun resolvePalette(a: Appearance, systemDark: Boolean): Palette {
    val key = if (a.theme == "system") (if (systemDark) "dark" else "light") else a.theme
    var palette = PALETTES[key] ?: PALETTES.getValue("midnight")
    if (validColor(a.background)) palette = withBackground(palette, a.background)
    return palette.withAccent(a.accent.ifEmpty { null })
}

fun color(hex: String): Color = Color(android.graphics.Color.parseColor(hex))

val LocalPalette = staticCompositionLocalOf { PALETTES.getValue("midnight").withAccent() }
val LocalAppearance = staticCompositionLocalOf { Appearance() }

/** Shortcuts for the extra (non-Material) colours. */
object Tones {
    val text @Composable get() = color(LocalPalette.current.text)
    val muted @Composable get() = color(LocalPalette.current.muted)
    val border @Composable get() = color(LocalPalette.current.border)
    val surface @Composable get() = color(LocalPalette.current.surface)
    val field @Composable get() = color(LocalPalette.current.field)
    @Composable fun of(tone: String): Color = color(LocalPalette.current.tone(tone))
    @Composable fun rating(rating: String): Color = of(RATING_TONES[rating] ?: "muted")
}

val MonoFamily: FontFamily = FontFamily.Monospace

@Composable
fun AppTheme(appearance: Appearance, content: @Composable () -> Unit) {
    val p = resolvePalette(appearance, isSystemInDarkTheme())
    val family = when (appearance.font) {
        "sans" -> FontFamily.SansSerif
        "serif" -> FontFamily.Serif
        "monospace" -> FontFamily.Monospace
        else -> FontFamily.Default
    }
    val scheme = if (p.dark) {
        darkColorScheme(
            primary = color(p.accent), onPrimary = color(p.accentText), primaryContainer = color(p.selectBg),
            onPrimaryContainer = color(p.selectFg), secondary = color(p.accent), onSecondary = color(p.accentText),
            secondaryContainer = color(p.selectBg), onSecondaryContainer = color(p.selectFg),
            background = color(p.bg), onBackground = color(p.text), surface = color(p.bg), onSurface = color(p.text),
            surfaceVariant = color(p.surface), onSurfaceVariant = color(p.muted), surfaceContainer = color(p.surface),
            surfaceContainerHigh = color(p.surface), surfaceContainerHighest = color(p.button),
            surfaceContainerLow = color(p.field), surfaceContainerLowest = color(p.field),
            error = color(p.danger), onError = color(readableOn(p.danger)), outline = color(p.border),
            outlineVariant = color(p.border),
        )
    } else {
        lightColorScheme(
            primary = color(p.accent), onPrimary = color(p.accentText), primaryContainer = color(p.selectBg),
            onPrimaryContainer = color(p.selectFg), secondary = color(p.accent), onSecondary = color(p.accentText),
            secondaryContainer = color(p.selectBg), onSecondaryContainer = color(p.selectFg),
            background = color(p.bg), onBackground = color(p.text), surface = color(p.bg), onSurface = color(p.text),
            surfaceVariant = color(p.surface), onSurfaceVariant = color(p.muted), surfaceContainer = color(p.surface),
            surfaceContainerHigh = color(p.surface), surfaceContainerHighest = color(p.button),
            surfaceContainerLow = color(p.field), surfaceContainerLowest = color(p.field),
            error = color(p.danger), onError = color(readableOn(p.danger)), outline = color(p.border),
            outlineVariant = color(p.border),
        )
    }
    val base = Typography()
    fun TextStyle.f() = copy(fontFamily = family)
    val typography = Typography(
        displayLarge = base.displayLarge.f(), displayMedium = base.displayMedium.f(), displaySmall = base.displaySmall.f(),
        headlineLarge = base.headlineLarge.f(), headlineMedium = base.headlineMedium.f(), headlineSmall = base.headlineSmall.f(),
        titleLarge = base.titleLarge.f(), titleMedium = base.titleMedium.f(), titleSmall = base.titleSmall.f(),
        bodyLarge = base.bodyLarge.f(), bodyMedium = base.bodyMedium.f(), bodySmall = base.bodySmall.f(),
        labelLarge = base.labelLarge.f(), labelMedium = base.labelMedium.f(), labelSmall = base.labelSmall.f(),
    )
    val density = LocalDensity.current
    CompositionLocalProvider(
        LocalPalette provides p,
        LocalAppearance provides appearance,
        LocalDensity provides Density(density.density, density.fontScale * appearance.textScale),
    ) {
        MaterialTheme(colorScheme = scheme, typography = typography, content = content)
    }
}
