package com.localpasswordvault.autofill

import android.app.Activity
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.autofill.AutofillManager
import android.widget.Toast
import com.localpasswordvault.Session
import com.localpasswordvault.core.Totp

/**
 * Invisible step between tapping a login suggestion and it being filled: copies the item's current 2FA code
 * so it can be pasted when the site asks for it (browsers like Firefox don't offer code boxes to autofill).
 */
class AutofillCopyActivity : Activity() {
    companion object {
        const val EXTRA_ENTRY = "entry"
    }

    @Suppress("DEPRECATION")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setResult(RESULT_CANCELED)
        val structure = if (Build.VERSION.SDK_INT >= 33) {
            intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE, AssistStructure::class.java)
        } else intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE)
        val entry = intent.getStringExtra(EXTRA_ENTRY)?.let { Session.vault?.getEntry(it) }
        val parsed = structure?.let { runCatching { FieldParser.parse(it) }.getOrNull() }
        if (entry != null && parsed != null) {
            val dataset = Responses.dataset(this, entry, parsed, copyStep = false)
            if (dataset != null) {
                runCatching { Totp.current(entry.totp) }.getOrNull()?.let { c ->
                    Session.copy(c.code, "2FA code")
                    Toast.makeText(this, "2FA code copied - paste it when ${entry.title.ifEmpty { "the site" }} asks for it",
                                   Toast.LENGTH_LONG).show()
                }
                setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset))
            }
        }
        finish()
    }
}
