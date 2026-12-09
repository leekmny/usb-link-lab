package com.usblinklab.android.core

import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CharacterCodingException

data class ItemMeta(val kind: String, val name: String, val mediaType: String, val size: Long) {
    internal fun body() = UlabBody.json(
        "kind" to kind, "name" to name, "media_type" to mediaType,
        "size" to size, "chunk_size" to UlabWire.CHUNK,
    )
}

internal object UlabBody {
    const val TEXT_TYPE = "text/plain; charset=utf-8"
    private val sha = Regex("[0-9a-f]{64}")
    private val device = Regex("CON(?:IN\\$|OUT\\$)?|PRN|AUX|NUL|(?:COM|LPT)[1-9\u00b9\u00b2\u00b3]", RegexOption.IGNORE_CASE)

    fun utf8(bytes: ByteArray): String = try {
        Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString()
    } catch (e: CharacterCodingException) {
        throw WireException("Invalid UTF-8", e)
    }

    fun utf8(value: String): ByteArray = try {
        val encoded = Charsets.UTF_8.newEncoder().encode(CharBuffer.wrap(value))
        ByteArray(encoded.remaining()).also { encoded.get(it) }
    } catch (e: CharacterCodingException) {
        throw WireException("Invalid Unicode scalar string", e)
    }

    fun check(meta: ItemMeta) {
        val (kind, name, media, size) = meta
        when (kind) {
            "text" -> checkWire(name.isEmpty() && media == TEXT_TYPE && size in 0..UlabWire.TEXT_LIMIT,
                "Invalid text metadata")
            "image", "file" -> {
                checkWire(utf8(name).size in 1..255 && !name.endsWith(' ') && !name.endsWith('.') &&
                    !device.matches(name.substringBefore('.').trimEnd(' ')) &&
                    name.none { it in "<>:\"/\\|?*" || Character.isISOControl(it) }, "Unsafe filename")
                checkWire(size in 0..UlabWire.FILE_LIMIT && media.length in 1..127 &&
                    media.all { it in ' '..'~' } && (kind != "image" || media.startsWith("image/")),
                    "Invalid file metadata")
            }
            else -> throw WireException("Unknown item kind")
        }
    }

    fun json(vararg pairs: Pair<String, Any>): ByteArray {
        fun quote(value: String) = buildString {
            append('"')
            for (c in value) when {
                c == '"' || c == '\\' -> { append('\\'); append(c) }
                c < ' ' -> { append("\\u"); append(c.code.toString(16).padStart(4, '0')) }
                else -> append(c)
            }
            append('"')
        }
        return utf8(pairs.joinToString(",", "{", "}") { (key, value) ->
            quote(key) + ":" + if (value is String) quote(value) else value.toString()
        })
    }

    fun meta(body: Map<String, Any>) = ItemMeta(
        body.getValue("kind") as String, body.getValue("name") as String,
        body.getValue("media_type") as String, (body.getValue("size") as ULong).toLong(),
    )

    fun validate(frame: Frame): Map<String, Any> {
        checkWire(frame.body.size <= UlabWire.JSON_LIMIT, "Oversized JSON")
        val body = FlatJson(utf8(frame.body)).parse()
        fun fields(strings: Set<String> = emptySet(), ints: Set<String> = emptySet()) {
            checkWire(body.keys == strings + ints && strings.all { body[it] is String } &&
                ints.all { body[it] is ULong }, "Unexpected JSON fields or types")
        }
        when (frame.type) {
            FrameType.OPEN -> {
                fields(ints = setOf("mode"))
                checkWire(body["mode"] == frame.mode.ordinal.toULong(), "OPEN mode mismatch")
            }
            FrameType.META -> {
                fields(setOf("kind", "name", "media_type"), setOf("size", "chunk_size"))
                checkWire(body["chunk_size"] == UlabWire.CHUNK.toULong() &&
                    body["size"] as ULong <= UlabWire.FILE_LIMIT.toULong(), "Invalid META size")
                check(meta(body))
            }
            FrameType.END -> {
                fields(setOf("sha256"), setOf("bytes", "chunks"))
                checkWire(body["bytes"] as ULong <= UlabWire.FILE_LIMIT.toULong() &&
                    frame.index <= (UlabWire.FILE_LIMIT / UlabWire.CHUNK).toULong() &&
                    body["chunks"] == frame.index && sha.matches(body["sha256"] as String), "Invalid END")
            }
            FrameType.ACK, FrameType.DRAIN -> {
                fields(setOf("stage"))
                val other = if (frame.type == FrameType.ACK) "complete" else "request"
                checkWire(body["stage"] == "ready" || body["stage"] == other, "Invalid stage")
            }
            FrameType.ERROR -> {
                fields(setOf("code"))
                checkWire(body["code"] == "protocol_error", "Invalid error code")
            }
            FrameType.DATA -> throw WireException("DATA is not JSON")
        }
        return body
    }

    /** The protocol accepts only string and unsigned integer values in flat objects. */
    private class FlatJson(private val input: String) {
        private var pos = 0
        private fun peek() = input.getOrNull(pos)
        private fun space() { while (peek() in listOf(' ', '\t', '\r', '\n')) pos++ }
        private fun take(c: Char): Boolean {
            if (peek() != c) return false
            pos++
            return true
        }
        private fun expect(c: Char) = checkWire(take(c), "Malformed JSON")

        fun parse(): Map<String, Any> {
            val result = linkedMapOf<String, Any>()
            space()
            expect('{')
            space()
            if (!take('}')) {
                do {
                    space()
                    val key = string()
                    checkWire(!result.containsKey(key), "Duplicate JSON member")
                    space()
                    expect(':')
                    space()
                    result[key] = if (peek() == '"') string() else number()
                    space()
                } while (take(','))
                expect('}')
            }
            space()
            checkWire(pos == input.length, "Trailing JSON data")
            return result
        }

        private fun number(): ULong {
            val start = pos
            if (!take('0')) {
                checkWire((peek() ?: '\u0000') in '1'..'9', "Expected unsigned integer")
                while ((peek() ?: '\u0000') in '0'..'9') pos++
            }
            return input.substring(start, pos).toULongOrNull() ?: throw WireException("Integer overflow")
        }

        private fun string(): String {
            expect('"')
            val value = buildString {
                while (!take('"')) {
                    val c = peek() ?: throw WireException("Unterminated JSON string")
                    pos++
                    checkWire(c >= ' ', "Unescaped JSON control character")
                    append(if (c == '\\') escape() else c)
                }
            }
            utf8(value)
            return value
        }

        private fun escape(): Char {
            val c = peek() ?: throw WireException("Incomplete JSON escape")
            pos++
            return when (c) {
                '"', '\\', '/' -> c
                'b' -> '\b'
                'f' -> '\u000c'
                'n' -> '\n'
                'r' -> '\r'
                't' -> '\t'
                'u' -> {
                    val hex = input.substring(pos, minOf(pos + 4, input.length))
                    checkWire(hex.length == 4 && hex.all { it in "0123456789abcdefABCDEF" }, "Invalid Unicode escape")
                    pos += 4
                    hex.toInt(16).toChar()
                }
                else -> throw WireException("Invalid JSON escape")
            }
        }
    }
}
