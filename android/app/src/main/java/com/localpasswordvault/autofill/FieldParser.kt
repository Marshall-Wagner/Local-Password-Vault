package com.localpasswordvault.autofill

import android.app.assist.AssistStructure
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import java.util.Locale

/** The login fields found on a screen of another app or web page. */
class ParsedStructure(
    val packageName: String,
    val webDomain: String?,
    val usernameIds: List<AutofillId>,
    val passwordIds: List<AutofillId>,
    val usernameValue: String?,
    val passwordValue: String?,
    /** One-time-code boxes (2FA): filled with the current TOTP code. */
    val otpIds: List<AutofillId> = emptyList(),
) {
    val allIds: List<AutofillId> get() = usernameIds + passwordIds + otpIds
    val isEmpty: Boolean get() = usernameIds.isEmpty() && passwordIds.isEmpty() && otpIds.isEmpty()
    /** A "enter the code from your authenticator app" screen. */
    val isOtpOnly: Boolean get() = otpIds.isNotEmpty() && usernameIds.isEmpty() && passwordIds.isEmpty()

    /** Browsers are trusted to report the site; anything else is identified by its package name. */
    val isBrowser: Boolean get() = packageName in KNOWN_BROWSERS
    val trustedDomain: String? get() = if (isBrowser) webDomain?.takeIf { it.isNotBlank() } else null
}

private enum class Kind { USERNAME, PASSWORD, OTP, TEXT }

/** Finds username and password fields from autofill hints, HTML attributes, input types and field names. */
object FieldParser {
    private val USER_WORDS = listOf("user", "email", "e-mail", "login", "account", "identifier", "uname")
    private val PASSWORD_WORDS = listOf("password", "passwd", "passwort", "contraseña", "mot de passe", "pwd")
    private val SKIP_WORDS = listOf("search", "captcha", "otp", "code", "coupon", "promo")
    private val OTP_WORDS = listOf("otp", "totp", "2fa", "mfa", "twofactor", "two-factor", "two_factor", "one-time",
                                   "onetime", "authcode", "auth_code", "verification", "authenticator", "app_code",
                                   "approvals_code")
    /** Card security codes look like one-time codes; never offer 2FA codes there. */
    private val CARD_WORDS = listOf("cvv", "cvc", "csc", "card", "cc-")

    fun parse(structure: AssistStructure): ParsedStructure {
        val fields = mutableListOf<Pair<Kind, AssistStructure.ViewNode>>()
        var domain: String? = null
        fun visit(node: AssistStructure.ViewNode) {
            node.webDomain?.takeIf { it.isNotBlank() }?.let { domain = it }
            if (node.visibility == View.VISIBLE && node.autofillId != null && node.autofillType == View.AUTOFILL_TYPE_TEXT) {
                classify(node)?.let { fields += it to node }
            }
            for (i in 0 until node.childCount) visit(node.getChildAt(i))
        }
        for (i in 0 until structure.windowNodeCount) visit(structure.getWindowNodeAt(i).rootViewNode)

        val passwords = fields.filter { it.first == Kind.PASSWORD }.map { it.second }
        var users = fields.filter { it.first == Kind.USERNAME }.map { it.second }
        if (users.isEmpty() && passwords.isNotEmpty()) {
            // No obvious username field: use the text field just before the first password field.
            val firstPassword = fields.indexOfFirst { it.first == Kind.PASSWORD }
            fields.subList(0, firstPassword).lastOrNull { it.first == Kind.TEXT }?.let { users = listOf(it.second) }
        }
        fun value(nodes: List<AssistStructure.ViewNode>) = nodes.firstNotNullOfOrNull { n ->
            n.autofillValue?.takeIf { it.isText }?.textValue?.toString()?.takeIf { it.isNotEmpty() }
        }
        return ParsedStructure(
            packageName = structure.activityComponent?.packageName ?: "",
            webDomain = domain,
            usernameIds = users.mapNotNull { it.autofillId }.distinct(),
            passwordIds = passwords.mapNotNull { it.autofillId }.distinct(),
            usernameValue = value(users),
            passwordValue = value(passwords),
            otpIds = fields.filter { it.first == Kind.OTP }.mapNotNull { it.second.autofillId }.distinct().take(1),
        )
    }

    private fun classify(node: AssistStructure.ViewNode): Kind? {
        val hints = node.autofillHints?.map { it.lowercase(Locale.ROOT) }.orEmpty()
        // One-time codes first: their names ("otp", "code") would otherwise be skipped.
        if (hints.any { "otp" in it || it == "one-time-code" || "2fa" in it }) return Kind.OTP
        if (hints.any { "password" in it }) return Kind.PASSWORD
        if (hints.any { "username" in it || "email" in it || it == "login" }) return Kind.USERNAME
        if (hints.isNotEmpty() && hints.none { it == "off" || it == "on" }) return null // a known non-login field

        node.htmlInfo?.takeIf { it.tag.equals("input", ignoreCase = true) }?.let { html ->
            val attrs = html.attributes.orEmpty().associate { (it.first ?: "").lowercase(Locale.ROOT) to (it.second ?: "").lowercase(Locale.ROOT) }
            val type = attrs["type"] ?: "text"
            val names = listOfNotNull(attrs["name"], attrs["id"], attrs["autocomplete"], attrs["placeholder"],
                                      attrs["aria-label"]).joinToString(" ")
            val maxLength = attrs["maxlength"]?.toIntOrNull()
            val codeLike = "code" in names && (maxLength == null || maxLength in 6..10)
            val card = CARD_WORDS.any { it in names }
            return when {
                attrs["autocomplete"] == "one-time-code" -> Kind.OTP
                !card && type in setOf("text", "tel", "number") && (OTP_WORDS.any { it in names } || codeLike) -> Kind.OTP
                card -> null
                type == "password" -> Kind.PASSWORD
                type in setOf("hidden", "submit", "button", "checkbox", "radio", "search", "number", "tel", "url") -> null
                SKIP_WORDS.any { it in names } -> null
                type == "email" || USER_WORDS.any { it in names } -> Kind.USERNAME
                else -> Kind.TEXT
            }
        }

        val inputType = node.inputType
        val inputClass = inputType and InputType.TYPE_MASK_CLASS
        val variation = inputType and InputType.TYPE_MASK_VARIATION
        if (inputClass == InputType.TYPE_CLASS_TEXT) {
            when (variation) {
                InputType.TYPE_TEXT_VARIATION_PASSWORD, InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD,
                InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD -> return Kind.PASSWORD
                InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS, InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS -> return Kind.USERNAME
            }
        }
        if (inputClass == InputType.TYPE_CLASS_NUMBER && variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD) return Kind.PASSWORD
        val words = listOfNotNull(node.idEntry, node.hint, node.contentDescription?.toString()).joinToString(" ").lowercase(Locale.ROOT)
        return when {
            CARD_WORDS.any { it in words } -> null
            OTP_WORDS.any { it in words } && variation != InputType.TYPE_TEXT_VARIATION_PASSWORD -> Kind.OTP
            SKIP_WORDS.any { it in words } -> null
            PASSWORD_WORDS.any { it in words } -> Kind.PASSWORD
            USER_WORDS.any { it in words } -> Kind.USERNAME
            inputClass == InputType.TYPE_CLASS_TEXT || inputClass == 0 -> Kind.TEXT
            else -> null
        }
    }
}

/** Browsers whose reported web address is trusted for matching saved sites. */
val KNOWN_BROWSERS = setOf(
    "com.android.chrome", "com.chrome.beta", "com.chrome.dev", "com.chrome.canary", "org.chromium.chrome",
    "org.mozilla.firefox", "org.mozilla.firefox_beta", "org.mozilla.fenix", "org.mozilla.focus", "org.mozilla.klar",
    "com.brave.browser", "com.brave.browser_beta", "com.microsoft.emmx", "com.sec.android.app.sbrowser",
    "com.sec.android.app.sbrowser.beta", "com.opera.browser", "com.opera.mini.native", "com.opera.gx",
    "com.duckduckgo.mobile.android", "com.vivaldi.browser", "com.kiwibrowser.browser", "com.ecosia.android",
    "app.vanadium.browser", "org.torproject.torbrowser", "com.mi.globalbrowser", "org.ironfoxoss.ironfox",
    "io.github.forkmaintainers.iceraven", "mark.via.gp",
)
