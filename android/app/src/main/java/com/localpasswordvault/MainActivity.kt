package com.localpasswordvault

import android.os.Bundle
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.Modifier
import androidx.core.view.WindowCompat
import com.localpasswordvault.ui.theme.LocalPalette
import androidx.compose.foundation.layout.fillMaxSize
import com.localpasswordvault.ui.AppearanceScreen
import com.localpasswordvault.ui.CheckerScreen
import com.localpasswordvault.ui.CrackTimeForScreen
import com.localpasswordvault.ui.DetailScreen
import com.localpasswordvault.ui.EditScreen
import com.localpasswordvault.ui.EntriesScreen
import com.localpasswordvault.ui.ExportScreen
import com.localpasswordvault.ui.GeneratorScreen
import com.localpasswordvault.ui.ImportScreen
import com.localpasswordvault.ui.ReportScreen
import com.localpasswordvault.ui.SettingsScreen
import com.localpasswordvault.ui.StartScreen
import com.localpasswordvault.ui.theme.AppTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        setContent {
            val block = Session.blockScreenshots
            LaunchedEffect(block) { applyScreenshotBlocking(this@MainActivity, block) }
            AppTheme(Session.appearance) {
                SystemBarIcons(this)
                Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) { AppNavHost() }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        Session.expectingExternalActivity = false
        Session.touch()
    }

    override fun dispatchTouchEvent(ev: MotionEvent?): Boolean {
        Session.touch()
        return super.dispatchTouchEvent(ev)
    }

    override fun dispatchKeyEvent(event: KeyEvent): Boolean {
        Session.touch()
        return super.dispatchKeyEvent(event)
    }
}

/** Light status/navigation bar icons on dark themes and dark icons on light ones. */
@Composable
fun SystemBarIcons(activity: ComponentActivity) {
    val dark = LocalPalette.current.dark
    SideEffect {
        WindowCompat.getInsetsController(activity.window, activity.window.decorView).apply {
            isAppearanceLightStatusBars = !dark
            isAppearanceLightNavigationBars = !dark
        }
    }
}

/** FLAG_SECURE: no screenshots or screen recording, and a blank thumbnail in recent apps. */
fun applyScreenshotBlocking(activity: ComponentActivity, block: Boolean) {
    if (block) activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    else activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
}

@Composable
fun AppNavHost() {
    val screen = Nav.current
    val vault = Session.vault
    LaunchedEffect(screen, vault) {
        when {
            screen.needsVault && vault == null -> Nav.reset(Screen.Start)
            screen == Screen.Start && vault != null -> Nav.reset(Screen.Entries) // e.g. unlocked from autofill
        }
    }
    BackHandler(enabled = Nav.stack.size > 1) { Nav.back() }
    if (screen.needsVault && vault == null) return
    when (screen) {
        Screen.Start -> StartScreen()
        Screen.Entries -> EntriesScreen()
        is Screen.Detail -> DetailScreen(screen.id)
        is Screen.Edit -> EditScreen(screen.id, screen.itemType)
        is Screen.CrackTimeFor -> CrackTimeForScreen(screen.id)
        Screen.Generator -> GeneratorScreen()
        Screen.Checker -> CheckerScreen()
        Screen.Appearance -> AppearanceScreen()
        Screen.Report -> ReportScreen()
        Screen.Import -> ImportScreen()
        Screen.Export -> ExportScreen()
        Screen.Settings -> SettingsScreen()
    }
}
