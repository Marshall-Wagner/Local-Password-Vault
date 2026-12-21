package com.localpasswordvault.autofill

import com.localpasswordvault.core.Entropy
import com.localpasswordvault.core.Entry
import com.localpasswordvault.core.PublicSuffixes
import com.localpasswordvault.core.Totp
import java.util.Locale

/**
 * Which vault items belong to the app or web page being filled.
 * Websites match on their registrable domain from the Public Suffix List (login.example.com fills on
 * www.example.com, but alice.github.io never fills on bob.github.io) - the same rule as the Windows app and
 * the browser extension.
 * Apps match only items that list "androidapp://<package>" - chosen once by the user, so a look-alike
 * app can never get another app's password just by having a similar name.
 */
object Matcher {
    const val APP_SCHEME = "androidapp://"

    fun baseDomain(host: String): String = PublicSuffixes.registrableDomain(host)

    fun appUri(packageName: String) = APP_SCHEME + packageName

    private fun isAppUrl(url: String) = url.lowercase(Locale.ROOT).startsWith(APP_SCHEME)

    /** The site of an address saved in an item ("https://Login.Straße.de/x" -> "xn--strae-oqa.de"). */
    fun siteOf(url: String): String =
        baseDomain(Entropy.hostname(url.replace('Σ', 'σ'))) // a capital sigma is always "σ", as in browsers

    fun matchesDomain(entry: Entry, domain: String): Boolean {
        val want = baseDomain(domain)
        return want.isNotEmpty() && entry.urls.any { !isAppUrl(it) && siteOf(it) == want }
    }

    fun matchesApp(entry: Entry, packageName: String): Boolean =
        entry.urls.any { isAppUrl(it) && it.substring(APP_SCHEME.length).trimEnd('/').equals(packageName, ignoreCase = true) }

    fun matches(entry: Entry, parsed: ParsedStructure): Boolean {
        val domain = parsed.trustedDomain
        return if (domain != null) matchesDomain(entry, domain) else matchesApp(entry, parsed.packageName)
    }

    /** Items that can fill this screen: logins, or - on a 2FA code screen - items with a working 2FA key. */
    fun usable(entry: Entry, parsed: ParsedStructure): Boolean =
        if (parsed.isOtpOnly) Totp.isValid(entry.totp) else entry.password.isNotEmpty() || entry.loginName.isNotEmpty()

    fun find(entries: List<Entry>, parsed: ParsedStructure): List<Entry> =
        entries.filter { usable(it, parsed) && matches(it, parsed) }
            .sortedWith(compareBy(String.CASE_INSENSITIVE_ORDER) { it.title })

    /** Where the user is filling: "github.com" or the app's package name. */
    fun describe(parsed: ParsedStructure): String = parsed.trustedDomain?.let { baseDomain(it) } ?: parsed.packageName

    /** Address to store in an item so it matches here next time. */
    fun urlFor(parsed: ParsedStructure): String =
        parsed.trustedDomain?.let { "https://" + it.lowercase(Locale.ROOT) } ?: appUri(parsed.packageName)

    /** A readable default title, e.g. "github.com" or "Instagram" (from com.instagram.android). */
    fun suggestTitle(parsed: ParsedStructure): String {
        parsed.trustedDomain?.let { return baseDomain(it) }
        val ignore = setOf("com", "org", "net", "android", "app", "apps", "mobile", "www", "client", "google", "co")
        val word = parsed.packageName.split('.').filter { it.length > 2 && it !in ignore }.firstOrNull() ?: parsed.packageName
        return word.replaceFirstChar { it.titlecase(Locale.ROOT) }
    }
}
