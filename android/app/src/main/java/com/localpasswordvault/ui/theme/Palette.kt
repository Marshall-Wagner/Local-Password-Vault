package com.localpasswordvault.ui.theme

import kotlin.math.pow

/**
 * Colour themes - the same palettes, accent and background logic as the Windows app (theme.py),
 * including the contrast guarantees (WCAG 4.5:1 for text) for custom backgrounds.
 */
data class Palette(
    val key: String,
    val label: String,
    val dark: Boolean,
    val bg: String,
    val surface: String,
    val field: String,
    val text: String,
    val muted: String,
    val border: String,
    val button: String,
    val hover: String,
    val pressed: String,
    val trough: String,
    val accent: String,
    val danger: String,
    val warning: String,
    val fair: String,
    val success: String,
    val strong: String,
    val selectStrength: Double = 0.3,
    val accentText: String = "",
    val accentHover: String = "",
    val selectBg: String = "",
    val selectFg: String = "",
) {
    fun withAccent(custom: String? = null): Palette {
        val accent = if (validColor(custom)) custom!!.lowercase() else this.accent
        val (selectBg, selectFg) = if (selectStrength >= 1) accent to readableOn(accent) else {
            var strength = selectStrength
            var bg = mix(field, accent, strength)
            while (contrast(text, bg) < 4.5 && strength > 0) {
                strength = maxOf(strength - 0.05, 0.0)
                bg = mix(field, accent, strength)
            }
            bg to text
        }
        return copy(accent = accent, accentText = readableOn(accent),
                    accentHover = mix(accent, if (dark) "#ffffff" else "#000000", 0.15),
                    selectBg = selectBg, selectFg = selectFg)
    }

    fun tone(name: String): String = when (name) {
        "danger" -> danger; "warning" -> warning; "fair" -> fair; "success" -> success; "strong" -> strong
        "accent" -> accent; else -> muted
    }
}

private fun rgb(color: String): IntArray {
    val c = color.removePrefix("#")
    return intArrayOf(c.substring(0, 2).toInt(16), c.substring(2, 4).toInt(16), c.substring(4, 6).toInt(16))
}

private fun hex(r: Double, g: Double, b: Double): String =
    "#%02x%02x%02x".format(*listOf(r, g, b).map { Math.round(it).toInt().coerceIn(0, 255) }.toTypedArray())

fun mix(a: String, b: String, t: Double): String {
    val x = rgb(a)
    val y = rgb(b)
    return hex(x[0] + (y[0] - x[0]) * t, x[1] + (y[1] - x[1]) * t, x[2] + (y[2] - x[2]) * t)
}

fun luminance(color: String): Double {
    fun channel(v: Int): Double {
        val c = v / 255.0
        return if (c <= 0.03928) c / 12.92 else ((c + 0.055) / 1.055).pow(2.4)
    }
    val (r, g, b) = rgb(color).map(::channel)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b
}

fun contrast(a: String, b: String): Double {
    val la = luminance(a)
    val lb = luminance(b)
    return (maxOf(la, lb) + 0.05) / (minOf(la, lb) + 0.05)
}

fun readableOn(background: String): String =
    if (contrast("#ffffff", background) >= contrast("#111111", background)) "#ffffff" else "#111111"

fun validColor(value: String?): Boolean = value != null && Regex("#[0-9a-fA-F]{6}").matches(value)

private fun readable(color: String, backgrounds: List<String>, toward: String, minimum: Double = 4.5): String {
    for (step in 0..20) {
        val candidate = mix(color, toward, step / 20.0)
        if (backgrounds.all { contrast(candidate, it) >= minimum }) return candidate
    }
    return toward
}

val PALETTES: Map<String, Palette> = listOf(
    Palette("light", "Light", false, bg = "#f4f5f7", surface = "#e9ecf0", field = "#ffffff", text = "#1f2328",
            muted = "#5c636d", border = "#c5cad3", button = "#ffffff", hover = "#eceff3", pressed = "#dfe3e9",
            trough = "#e1e4e9", accent = "#2563eb", danger = "#c62828", warning = "#b13a08", fair = "#8a6100",
            success = "#276c2b", strong = "#1b5e20", selectStrength = 0.22),
    Palette("dark", "Dark", true, bg = "#1e1f22", surface = "#2b2d31", field = "#26282c", text = "#e6e6e6",
            muted = "#a0a6ad", border = "#3d4047", button = "#2f3136", hover = "#3a3d43", pressed = "#46494f",
            trough = "#34363b", accent = "#4c8dff", danger = "#ff6b6b", warning = "#ffa94d", fair = "#f2c94c",
            success = "#63d684", strong = "#3ddc84", selectStrength = 0.4),
    Palette("midnight", "Midnight", true, bg = "#0f172a", surface = "#1e293b", field = "#131c31", text = "#e2e8f0",
            muted = "#94a3b8", border = "#334155", button = "#1e293b", hover = "#273449", pressed = "#334155",
            trough = "#243047", accent = "#38bdf8", danger = "#f87171", warning = "#fb923c", fair = "#facc15",
            success = "#4ade80", strong = "#22c55e", selectStrength = 0.35),
    // Deep blue-black with a soft violet accent (bright enough to read as text, so buttons get dark text).
    Palette("twilight", "Twilight", true, bg = "#1b1b28", surface = "#282737", field = "#21202f", text = "#f0eef9",
            muted = "#a8a5bf", border = "#3b3952", button = "#2a2939", hover = "#343347", pressed = "#403e56",
            trough = "#302e44", accent = "#957dff", danger = "#ff7a8a", warning = "#ffab5e", fair = "#f5cf5a",
            success = "#5fd99a", strong = "#3fd17f", selectStrength = 0.35),
    Palette("sepia", "Sepia", false, bg = "#f5efe3", surface = "#ebe2d1", field = "#fffbf3", text = "#3b3127",
            muted = "#6e5f4e", border = "#d3c6b0", button = "#fffbf3", hover = "#f0e7d6", pressed = "#e4d8c3",
            trough = "#e6dccb", accent = "#b45f2a", danger = "#b3261e", warning = "#a84300", fair = "#7a5a00",
            success = "#2f6b2f", strong = "#1f5420", selectStrength = 0.25),
    Palette("high_contrast", "High contrast", true, bg = "#000000", surface = "#000000", field = "#000000",
            text = "#ffffff", muted = "#d0d0d0", border = "#ffffff", button = "#000000", hover = "#262626",
            pressed = "#404040", trough = "#262626", accent = "#ffd600", danger = "#ff6e6e", warning = "#ffa54f",
            fair = "#ffe066", success = "#69f0ae", strong = "#33ff88", selectStrength = 1.0),
).associateBy { it.key }

val THEME_CHOICES = linkedMapOf("system" to "Follow phone setting") + PALETTES.mapValues { it.value.label }
val ACCENT_PRESETS = listOf("Blue" to "#2563eb", "Sky" to "#0284c7", "Teal" to "#0d9488", "Green" to "#16a34a",
                            "Purple" to "#7c3aed", "Pink" to "#db2777", "Orange" to "#ea580c", "Red" to "#dc2626")
val BACKGROUND_PRESETS = listOf("Navy" to "#0f172a", "Charcoal" to "#1e1f22", "Black" to "#000000",
                                "Forest" to "#0f2318", "Plum" to "#1f1530", "Purple" to "#2e1065", "Slate" to "#2a3340",
                                "Light grey" to "#f4f5f7", "Warm white" to "#f5efe3", "Pale blue" to "#e8f1fb")
val RATING_TONES = mapOf("Very Weak" to "danger", "Weak" to "warning", "Fair" to "fair", "Strong" to "success",
                         "Very Strong" to "strong")

/** Rebuild a palette around a custom background, keeping every colour readable on it. */
fun withBackground(base: Palette, background: String): Palette {
    val bg = background.lowercase()
    val dark = luminance(bg) < 0.18
    val near = if (dark) listOf("#f2f2f2", "#ffffff") else listOf("#1f2328", "#000000")
    val text = (listOf(base.text) + near).firstOrNull { contrast(it, bg) >= 7 }
        ?: listOf("#ffffff", "#000000").maxBy { contrast(it, bg) }
    var field: String
    var surface: String
    var button: String
    var hover: String
    var pressed: String
    val trough: String
    if (dark) {
        field = mix(bg, text, 0.04); surface = mix(bg, text, 0.08); button = mix(bg, text, 0.09)
        hover = mix(bg, text, 0.15); pressed = mix(bg, text, 0.22); trough = mix(bg, text, 0.12)
    } else {
        field = mix(bg, "#ffffff", 0.8); button = field; surface = mix(bg, text, 0.05)
        hover = mix(bg, text, 0.06); pressed = mix(bg, text, 0.12); trough = mix(bg, text, 0.09)
    }
    val away = if (luminance(text) > 0.5) "#000000" else "#ffffff"
    field = readable(field, listOf(text), away)
    surface = readable(surface, listOf(text), away)
    button = readable(button, listOf(text), away)
    hover = readable(hover, listOf(text), away)
    pressed = readable(pressed, listOf(text), away)
    val border = if (base.key == "high_contrast") text else mix(bg, text, 0.22)
    val surfaces = listOf(bg, field, surface)
    val source = if (base.dark == dark) base else PALETTES.getValue(if (dark) "dark" else "light")
    return base.copy(
        dark = dark, bg = bg, surface = surface, field = field, text = text,
        muted = readable(mix(text, bg, 0.4), surfaces, text), border = border, button = button, hover = hover,
        pressed = pressed, trough = trough, accent = source.accent,
        danger = readable(source.danger, surfaces, text), warning = readable(source.warning, surfaces, text),
        fair = readable(source.fair, surfaces, text), success = readable(source.success, surfaces, text),
        strong = readable(source.strong, surfaces, text),
    )
}
