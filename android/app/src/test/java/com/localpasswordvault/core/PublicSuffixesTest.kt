package com.localpasswordvault.core

import com.localpasswordvault.autofill.Matcher
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Site matching must agree with the Windows app and the browser extension (fixture: tools/make_site_cases.py). */
class PublicSuffixesTest {
    @Test
    fun sameSitesAsTheWindowsApp() {
        val cases = Fixtures.json("site_cases.json")
        assertTrue(cases.size > 1000)
        val wrong = cases.mapNotNull { (host, want) ->
            val got = PublicSuffixes.registrableDomain(host)
            if (got == want.jsonPrimitive.content) null else "$host: got $got, want ${want.jsonPrimitive.content}"
        }
        assertEquals(emptyList<String>(), wrong.take(20))
    }

    @Test
    fun sharedHostingNamesAreSeparateSites() {
        val mine = Entry(title = "My page", urls = listOf("https://alice.github.io"), password = "x")
        assertTrue(Matcher.matchesDomain(mine, "alice.github.io"))
        assertTrue(Matcher.matchesDomain(mine, "www.alice.github.io"))
        assertFalse(Matcher.matchesDomain(mine, "evil.github.io"))
        val bank = Entry(title = "Bank", urls = listOf("https://mybank.co.il"), password = "x")
        assertTrue(Matcher.matchesDomain(bank, "login.mybank.co.il"))
        assertFalse(Matcher.matchesDomain(bank, "phish.co.il"))
        assertEquals("xn--bcher-kva.de", PublicSuffixes.registrableDomain("shop.bücher.de"))
    }

    /** Browsers keep ß and ς (straße.de is xn--strae-oqa.de), so an item saved as "straße.de" must match there. */
    @Test
    fun internationalNamesMatchWhatBrowsersVisit() {
        assertEquals("xn--strae-oqa.de", PublicSuffixes.registrableDomain("login.straße.de"))
        val item = Entry(title = "Straße", urls = listOf("https://Login.Straße.de/anmelden"), password = "x")
        assertTrue(Matcher.matchesDomain(item, "xn--strae-oqa.de"))
        assertFalse(Matcher.matchesDomain(item, "strasse.de"))
        // A capital sigma is always "σ" in browsers - even at the end of a word, where lower-casing makes "ς".
        val greek = Entry(title = "Σοφος", urls = listOf("https://ΣΟΦΟΣ.gr"), password = "x")
        assertEquals("xn--0xaakcn.gr", Matcher.siteOf("https://ΣΟΦΟΣ.gr"))
        assertTrue(Matcher.matchesDomain(greek, "www.xn--0xaakcn.gr"))
        assertEquals("xn--0xaajbq.gr", PublicSuffixes.registrableDomain("σοφος.gr"))
    }

    @Test
    fun punycodeIsTheSameAsPythons() {
        // Expected values from Python: "...".encode("punycode")
        assertEquals("strae-oqa", PublicSuffixes.punycode("straße"))
        assertEquals("bcher-kva", PublicSuffixes.punycode("bücher"))
        assertEquals("e28h", PublicSuffixes.punycode("😀")) // an emoji: one code point, two chars
        assertEquals("egbpdaj6bu4bxfgehfvwxn", PublicSuffixes.punycode(
            "ليهمابتكلموشعربي؟"))
    }
}
