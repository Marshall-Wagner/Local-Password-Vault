package com.localpasswordvault.core

import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import java.util.Locale
import java.util.UUID

val ITEM_TYPES = listOf("login", "note", "card", "identity", "alias", "other")
val ITEM_TYPE_LABELS = mapOf(
    "login" to "Login", "note" to "Secure note", "card" to "Credit card",
    "identity" to "Identity", "alias" to "Email alias", "other" to "Other",
)
const val MAX_PASSWORD_HISTORY = 10

fun nowSeconds(): Double = System.currentTimeMillis() / 1000.0
fun newEntryId(): String = UUID.randomUUID().toString().replace("-", "")

data class CustomField(val name: String, val value: String, val hidden: Boolean = false)

data class HistoryItem(val password: String, val retired: Double)

/** One vault item. Field names and meaning match the Windows app exactly. */
data class Entry(
    val title: String,
    val username: String = "",
    val email: String = "",
    val password: String = "",
    val urls: List<String> = emptyList(),
    val notes: String = "",
    val totp: String = "",
    val folder: String = "",
    val itemType: String = "login",
    val customFields: List<CustomField> = emptyList(),
    val passwordHistory: List<HistoryItem> = emptyList(),
    val source: String = "",
    val created: Double = nowSeconds(),
    val modified: Double = nowSeconds(),
    val id: String = newEntryId(),
) {
    /** What you type in the "username" box: the username, else the email. */
    val loginName: String get() = username.ifEmpty { email }
    val primaryUrl: String get() = urls.firstOrNull() ?: ""

    /** Change the password, remembering the previous one in the history. */
    fun withPassword(newPassword: String): Entry {
        if (newPassword == password) return this
        val history = if (password.isNotEmpty()) {
            (listOf(HistoryItem(password, nowSeconds())) + passwordHistory).take(MAX_PASSWORD_HISTORY)
        } else passwordHistory
        return copy(password = newPassword, passwordHistory = history)
    }

    fun touched(): Entry = copy(modified = nowSeconds())

    /** Case-insensitive search across the non-secret fields (every word must appear). */
    fun matches(query: String): Boolean {
        val words = query.lowercase(Locale.ROOT).split(Regex("\\s+")).filter { it.isNotEmpty() }
        if (words.isEmpty()) return true
        val haystack = (listOf(title, username, email, folder, notes) + urls).joinToString(" ").lowercase(Locale.ROOT)
        return words.all { it in haystack }
    }

    /** Identity used to detect duplicates when importing (same rule as the Windows app). */
    fun fingerprint(): List<String> = listOf(
        itemType,
        title.trim().lowercase(Locale.ROOT),
        loginName.trim().lowercase(Locale.ROOT),
        password,
        primaryUrl.trim().lowercase(Locale.ROOT).trimEnd('/'),
        if (password.isEmpty()) notes.trim() else "",
    )

    fun toJson(): JsonObject = buildJsonObject {
        put("title", title)
        put("username", username)
        put("email", email)
        put("password", password)
        putJsonArray("urls") { urls.forEach { add(JsonPrimitive(it)) } }
        put("notes", notes)
        put("totp", totp)
        put("folder", folder)
        put("item_type", itemType)
        putJsonArray("custom_fields") {
            customFields.forEach { cf ->
                addJsonObject { put("name", cf.name); put("value", cf.value); put("hidden", cf.hidden) }
            }
        }
        putJsonArray("password_history") {
            passwordHistory.forEach { h -> addJsonObject { put("password", h.password); put("retired", h.retired) } }
        }
        put("source", source)
        put("created", created)
        put("modified", modified)
        put("id", id)
    }

    companion object {
        fun fromJson(obj: JsonObject): Entry {
            val now = nowSeconds()
            val type = obj.str("item_type")?.takeIf { it in ITEM_TYPES } ?: "other" // same rule as the Windows app
            return Entry(
                title = obj["title"].textOrNull() ?: "",
                username = obj["username"].textOrNull() ?: "",
                email = obj["email"].textOrNull() ?: "",
                password = obj["password"].textOrNull() ?: "",
                urls = obj.arr("urls")?.mapNotNull { it.textOrNull()?.takeIf(String::isNotEmpty) } ?: emptyList(),
                notes = obj["notes"].textOrNull() ?: "",
                totp = obj["totp"].textOrNull() ?: "",
                folder = obj["folder"].textOrNull() ?: "",
                itemType = type,
                customFields = obj.arr("custom_fields")?.mapNotNull { e ->
                    (e as? JsonObject)?.let {
                        CustomField(it["name"].textOrNull() ?: "", it["value"].textOrNull() ?: "", it.bool("hidden") ?: false)
                    }
                } ?: emptyList(),
                passwordHistory = obj.arr("password_history")?.mapNotNull { e ->
                    (e as? JsonObject)?.let { HistoryItem(it.strOr("password"), it.num("retired") ?: now) }
                } ?: emptyList(),
                source = obj["source"].textOrNull() ?: "",
                created = obj.num("created") ?: now,
                modified = obj.num("modified") ?: now,
                id = obj.str("id")?.takeIf { it.isNotEmpty() } ?: newEntryId(),
            )
        }
    }
}
