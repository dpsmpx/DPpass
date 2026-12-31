package com.dpsmpx.dppass.subscriptions

import java.net.URLEncoder
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/** D-05: повреждённые байты нельзя молча заменять символом U+FFFD. */
internal fun strictUtf8(bytes: ByteArray): String? = try {
    Charsets.UTF_8.newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT)
        .decode(ByteBuffer.wrap(bytes)).toString()
} catch (_: CharacterCodingException) {
    null
}

// Даже в корректном UTF-8 после разбора escape-последовательностей JSON
// или YAML возможна непарная половина UTF-16. Кодировщик заменил бы её «?».
internal fun String.hasValidUnicode(): Boolean = none { it.isSurrogate() } || Charsets.UTF_8.newEncoder().canEncode(this)

internal fun String.requireValidUnicode(): String {
    require(hasValidUnicode())
    return this
}

internal fun encodeLinkPart(value: String): String =
    URLEncoder.encode(value.requireValidUnicode(), "UTF-8").replace("+", "%20")
