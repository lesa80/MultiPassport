package local.multipassport.android

fun retrySeconds(attempt: Int) = minOf(45, 3 shl attempt.coerceIn(0, 4))

fun failure(message: String): Pair<Boolean, String>? =
    when {
        listOf("403 Forbidden", "401 Unauthorized", "внешний доступ", "привязка устройства").any {
            message.contains(it, true)
        } -> true to "Проверьте права телефона и разрешение на внешний доступ в панели сервера."
        listOf(
                "x509:",
                "неизвестное устройство",
                "сертификат сервера",
                "bad certificate",
                "certificate required",
                "Ключ устройства",
            )
            .any { message.contains(it, true) } ->
            true to "Не удалось подтвердить сертификат устройства или сервера."
        message.startsWith("Требуется режим") ||
            message.startsWith("Для этой сборки") ||
            message.startsWith("Нет разрешения") -> false to message
        else -> null
    }

fun validEndpoint(raw: String): Boolean {
    if (raw.isBlank()) return true
    val host = raw.substringBeforeLast(':')
    val port = raw.substringAfterLast(':').toIntOrNull() ?: return false
    if (port !in 1024..65535 || host.length > 253 || '.' !in host) return false
    val parts = host.split('.')
    if (parts.all { label -> label.all { it.isDigit() } }) {
        return parts.size == 4 &&
            parts.all { it.toIntOrNull() in 0..255 && it.toInt().toString() == it } &&
            parts.first().toInt() !in listOf(0, 127) &&
            parts.first().toInt() < 224
    }
    return parts.all { Regex("[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?").matches(it) }
}
