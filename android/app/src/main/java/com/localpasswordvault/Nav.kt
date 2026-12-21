package com.localpasswordvault

import androidx.compose.runtime.mutableStateListOf

/** The app's screens. Secrets are never put in here (the stack only holds ids). */
sealed interface Screen {
    /** Screens that make no sense without an unlocked vault. */
    val needsVault: Boolean get() = true

    data object Start : Screen { override val needsVault get() = false }
    data object Entries : Screen
    data class Detail(val id: String) : Screen
    data class Edit(val id: String?, val itemType: String = "login") : Screen
    data class CrackTimeFor(val id: String) : Screen
    data object Generator : Screen { override val needsVault get() = false }
    data object Checker : Screen { override val needsVault get() = false }
    data object Appearance : Screen { override val needsVault get() = false }
    data object Report : Screen
    data object Import : Screen
    data object Export : Screen
    data object Settings : Screen
}

/** A tiny back stack (kept outside the Activity so it survives rotation). */
object Nav {
    val stack = mutableStateListOf<Screen>(Screen.Start)
    val current: Screen get() = stack.last()

    fun go(screen: Screen) {
        stack.add(screen)
    }

    fun back(): Boolean {
        if (stack.size <= 1) return false
        stack.removeAt(stack.lastIndex)
        return true
    }

    /** Clear the stack and show [screen]. */
    fun reset(screen: Screen) {
        stack.clear()
        stack.add(screen)
    }

    /** Leave the current screen and show [screen] instead. */
    fun replace(screen: Screen) {
        stack.removeAt(stack.lastIndex)
        stack.add(screen)
    }
}
