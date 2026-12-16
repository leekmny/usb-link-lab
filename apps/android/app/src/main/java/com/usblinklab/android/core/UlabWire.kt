package com.usblinklab.android.core

import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.NoSuchAlgorithmException
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

enum class Mode { PLAINTEXT, AES256GCM, CHACHA20POLY1305, HMACSHA256 }
enum class FrameType(val control: Boolean, val zeroId: Boolean = false) {
    OPEN(true), META(false), DATA(false), END(false), ACK(true), ERROR(true, true), DRAIN(true, true)
}

data class Frame(
    val type: FrameType, val mode: Mode, val sequence: Long, val id: ByteArray,
    val index: ULong, val body: ByteArray,
)

internal class WireException(message: String, cause: Throwable? = null) : IOException(message, cause)
internal fun checkWire(ok: Boolean, message: String) {
    if (!ok) throw WireException(message)
}

internal data class DirectionKeys(
    val hdr: ByteArray, val ctl: ByteArray, val aes: ByteArray, val chacha: ByteArray, val hmac: ByteArray,
) {
    fun byPurpose() = mapOf("hdr" to hdr, "ctl" to ctl, "aes" to aes, "chacha" to chacha, "hmac" to hmac)
}

internal object UlabWire {
    const val CHUNK = 65_536
    const val TEXT_LIMIT = 1_048_576L
    const val FILE_LIMIT = 1_073_741_824L
    const val JSON_LIMIT = 4096
    const val SESSION_LIMIT = 1L shl 32
    const val ITEM_LIMIT = 4096
    const val DEADLINE_MS = 10_000
    private const val FIXED = 72
    private const val TAG = 32
    const val QR = "ULABQR1:"
    private const val FIXTURE_DIGEST = "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd"
    private val magic = "ULAB0001".toByteArray()
    private val random = SecureRandom()
    private val hexChars = "0123456789abcdef"

    fun randomBytes(size: Int) = ByteArray(size).also(random::nextBytes)
    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
    fun hex(bytes: ByteArray): String = buildString(bytes.size * 2) {
        for (byte in bytes) {
            append(hexChars[(byte.toInt() and 255) ushr 4])
            append(hexChars[byte.toInt() and 15])
        }
    }
    fun unhex(text: String): ByteArray {
        require(text.length % 2 == 0 && text.all { it in "0123456789abcdefABCDEF" }) { "Invalid hex" }
        return ByteArray(text.length / 2) { text.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    }

    fun parsePsk(input: String): ByteArray {
        val error = "Enter 64 hex digits or a canonical ULABQR1 payload"
        val bytes = if (input.startsWith(QR)) {
            val payload = input.removePrefix(QR)
            require(payload.matches(Regex("[A-Za-z0-9_-]{43}"))) { error }
            Base64.getUrlDecoder().decode(payload).also {
                require(Base64.getUrlEncoder().withoutPadding().encodeToString(it) == payload) { error }
            }
        } else {
            require(input.length == 64) { error }
            unhex(input)
        }
        require(hex(sha256(bytes)) != FIXTURE_DIGEST) { "The public test key cannot be used for pairing" }
        return bytes
    }

    fun readInvitationPrefix(input: InputStream, beforeRead: () -> Unit): ByteArray =
        input.exact(magic.size, beforeRead).also { checkWire(it.contentEquals(magic), "Invalid pairing prefix") }

    private fun mac(key: ByteArray, vararg parts: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256"))
            parts.forEach { update(it) }
            doFinal()
        }

    private fun verify(expected: ByteArray, tag: ByteArray) =
        checkWire(MessageDigest.isEqual(expected, tag), "Authentication failed")

    private fun domain(name: String) = "ULAB1-$name\u0000".toByteArray(Charsets.US_ASCII)
    fun handshakeRecord(psk: ByteArray, kind: Int, nonce: ByteArray, prior: ByteArray = byteArrayOf()): ByteArray {
        val payload = magic + byteArrayOf(kind.toByte()) + nonce
        val name = listOf("CH", "SH", "CF")[kind - 1]
        return payload + mac(psk, domain(name), prior, payload)
    }

    fun keys(psk: ByteArray, th: ByteArray, direction: String): DirectionKeys {
        // RFC 5869 extract and a single expand block give the required 32 bytes.
        val prk = mac(th, psk)
        fun expand(purpose: String) = mac(prk, "ULAB1/$direction/$purpose".toByteArray(Charsets.US_ASCII), byteArrayOf(1))
        return DirectionKeys(expand("hdr"), expand("ctl"), expand("aes"), expand("chacha"), expand("hmac"))
    }

    fun handshake(
        input: InputStream, output: OutputStream, psk: ByteArray, client: Boolean,
        nonce: ByteArray = randomBytes(32), beforeRead: () -> Unit = {},
    ): Pair<DirectionKeys, DirectionKeys> {
        checkWire(psk.size == 32 && nonce.size == 32, "Invalid handshake parameters")
        fun record(size: Int, kind: Int, prior: ByteArray): ByteArray {
            val received = input.exact(size, beforeRead)
            verify(handshakeRecord(psk, kind, received.copyOfRange(9, size - TAG), prior), received)
            return received
        }
        fun send(record: ByteArray) = record.also { output.write(it); output.flush() }
        val ch: ByteArray
        val sh: ByteArray
        val cf: ByteArray
        if (client) {
            ch = send(handshakeRecord(psk, 1, nonce))
            sh = record(73, 2, ch)
            cf = send(handshakeRecord(psk, 3, byteArrayOf(), ch + sh))
        } else {
            ch = record(73, 1, byteArrayOf())
            sh = send(handshakeRecord(psk, 2, nonce, ch))
            cf = record(41, 3, ch + sh)
        }
        val th = sha256(ch + sh + cf)
        val c2s = keys(psk, th, "c2s")
        val s2c = keys(psk, th, "s2c")
        return if (client) c2s to s2c else s2c to c2s
    }

    fun nonce(sequence: Long): ByteArray = ByteBuffer.allocate(12).putInt(0).putLong(sequence).array()

    private fun overhead(type: FrameType, mode: Mode) = when {
        type.control || mode == Mode.HMACSHA256 -> TAG
        mode == Mode.PLAINTEXT -> 0
        else -> 16
    }

    private fun validate(type: FrameType, mode: Mode, seq: Long, id: ByteArray, index: ULong, n: Int) {
        checkWire(seq in 0 until SESSION_LIMIT, "Sequence outside session limit")
        checkWire(id.size == 16 && id.all { it == 0.toByte() } == type.zeroId, "Invalid item ID")
        checkWire(!type.zeroId || mode == Mode.PLAINTEXT, "Control frame requires mode zero")
        checkWire(!(type.control || type == FrameType.META) || index == 0uL, "Unexpected chunk index")
        checkWire(if (type == FrameType.DATA) n in 1..CHUNK else n in 0..JSON_LIMIT, "Invalid body length")
    }

    fun encode(frame: Frame, keys: DirectionKeys): ByteArray {
        val (type, mode, seq, id, index, body) = frame
        validate(type, mode, seq, id, index, body.size)
        if (type != FrameType.DATA) UlabBody.validate(frame)
        val prefix = ByteBuffer.allocate(4).putInt(FIXED + body.size + overhead(type, mode)).array()
        val header = ByteBuffer.allocate(40).put(1).put((type.ordinal + 1).toByte()).put(mode.ordinal.toByte())
            .put(0).putLong(seq).put(id).putLong(index.toLong()).putInt(body.size).array()
        val routing = prefix + header
        return routing + mac(keys.hdr, domain("HDR"), routing) +
            protect(type, mode, seq, routing, body, body.size, keys, true)
    }

    fun read(
        input: InputStream, keys: DirectionKeys, expected: Long,
        frameStarted: () -> Unit = {}, beforeRead: () -> Unit = {},
    ): Frame {
        val first = input.read()
        if (first < 0) throw EOFException("Peer disconnected")
        frameStarted()
        val prefix = byteArrayOf(first.toByte()) + input.exact(3, beforeRead)
        val length = ByteBuffer.wrap(prefix).int
        checkWire(length in FIXED..1_048_576, "Invalid frame length")
        val header = input.exact(40, beforeRead)
        val routing = prefix + header
        verify(mac(keys.hdr, domain("HDR"), routing), input.exact(TAG, beforeRead))
        val fields = ByteBuffer.wrap(header)
        val version = fields.get().toInt()
        val type = FrameType.entries.getOrNull(fields.get().toInt() - 1) ?: throw WireException("Unknown type")
        val mode = Mode.entries.getOrNull(fields.get().toInt()) ?: throw WireException("Unknown mode")
        checkWire(version == 1 && fields.get() == 0.toByte(), "Invalid version or flags")
        val seq = fields.long
        val id = ByteArray(16).also { fields.get(it) }
        val index = fields.long.toULong()
        val n = fields.int
        validate(type, mode, seq, id, index, n)
        checkWire(seq == expected, "Unexpected sequence")
        val bodySize = n + overhead(type, mode)
        checkWire(length == FIXED + bodySize, "Frame length mismatch")
        val body = protect(type, mode, seq, routing, input.exact(bodySize, beforeRead), n, keys, false)
        return Frame(type, mode, seq, id, index, body).also {
            if (type != FrameType.DATA) UlabBody.validate(it)
        }
    }

    private fun protect(
        type: FrameType, mode: Mode, seq: Long, routing: ByteArray,
        bytes: ByteArray, n: Int, keys: DirectionKeys, encrypt: Boolean,
    ): ByteArray {
        val aad = domain("PAYLOAD") + routing
        if (type.control || mode == Mode.HMACSHA256) {
            val plain = if (encrypt) bytes else bytes.copyOfRange(0, n)
            val tag = if (type.control) mac(keys.ctl, domain("CTL"), routing, plain) else mac(keys.hmac, aad, plain)
            if (encrypt) return plain + tag
            verify(tag, bytes.copyOfRange(n, bytes.size))
            return plain
        }
        if (mode == Mode.PLAINTEXT) return bytes
        val operation = if (encrypt) Cipher.ENCRYPT_MODE else Cipher.DECRYPT_MODE
        try {
            val cipher = if (mode == Mode.AES256GCM) {
                Cipher.getInstance("AES/GCM/NoPadding").apply {
                    init(operation, SecretKeySpec(keys.aes, "AES"), GCMParameterSpec(128, nonce(seq)))
                }
            } else {
                val providerCipher = try {
                    Cipher.getInstance("ChaCha20/Poly1305/NoPadding")
                } catch (_: NoSuchAlgorithmException) {
                    Cipher.getInstance("ChaCha20-Poly1305")
                }
                providerCipher.apply {
                    init(operation, SecretKeySpec(keys.chacha, "ChaCha20"), IvParameterSpec(nonce(seq)))
                }
            }
            cipher.updateAAD(aad)
            return cipher.doFinal(bytes)
        } catch (e: GeneralSecurityException) {
            throw WireException("AEAD operation failed", e)
        }
    }
}

internal fun InputStream.exact(size: Int, beforeRead: () -> Unit = {}): ByteArray {
    val bytes = ByteArray(size)
    var offset = 0
    while (offset < size) {
        beforeRead()
        val count = read(bytes, offset, size - offset)
        if (count < 0) throw EOFException("Stream closed during a record")
        offset += count
    }
    return bytes
}
