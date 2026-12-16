package com.usblinklab.android.core

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException

class UlabWireTest {
    private fun fixture(name: String) = JSONObject(checkNotNull(javaClass.getResource("/$name.json")).readText())
    private fun JSONObject.bytes(key: String) = UlabWire.unhex(getString(key))
    private val published = fixture("ulab1").getJSONObject("handshake")
    private val psk = published.bytes("psk")
    private fun keys(direction: String) = UlabWire.keys(psk, published.bytes("transcript_hash"), direction)

    @Test fun publishedHandshakeAndKeys() {
        val ch = UlabWire.handshakeRecord(psk, 1, published.bytes("nc"))
        val sh = UlabWire.handshakeRecord(psk, 2, published.bytes("ns"), ch)
        val cf = UlabWire.handshakeRecord(psk, 3, byteArrayOf(), ch + sh)
        assertArrayEquals(published.bytes("client_hello"), ch)
        assertArrayEquals(published.bytes("server_hello"), sh)
        assertArrayEquals(published.bytes("client_finish"), cf)
        assertArrayEquals(published.bytes("transcript_hash"), UlabWire.sha256(ch + sh + cf))
        for (direction in listOf("c2s", "s2c")) {
            val expected = published.getJSONObject("keys").getJSONObject(direction)
            for ((name, key) in keys(direction).byPurpose()) assertArrayEquals(expected.bytes(name), key)
        }
    }

    @Test fun appendixA6DataRecords() {
        val p = UlabWire.unhex("ec9588eb85952c20555342210a")
        val id = UlabWire.unhex("000102030405060708090a0b0c0d0e0f")
        val bodies = listOf(
            UlabWire.hex(p),
            "bb849151471526ecff5220478dd9a5931597bfac524fc3b554dfcb4ee1",
            "53695f5666e7845130fd75d8a289094e2f8a60ef5290d3e3bef04ece72",
            "ec9588eb85952c20555342210af5eaa80d078481d50b54ee0b9a4a76cd2edf79daeb00b78508fe01bbb07bf342",
        )
        for (mode in Mode.entries) {
            val wire = UlabWire.encode(Frame(FrameType.DATA, mode, 2, id, 0u, p), keys("c2s"))
            assertEquals(listOf("00000055", "00000065", "00000065", "00000075")[mode.ordinal],
                UlabWire.hex(wire.copyOfRange(0, 4)))
            assertEquals(bodies[mode.ordinal], UlabWire.hex(wire.copyOfRange(76, wire.size)))
            assertEquals("01030" + mode.ordinal + "000000000000000002000102030405060708090a0b0c0d0e0f00000000000000000000000d",
                UlabWire.hex(wire.copyOfRange(4, 44)))
            val mac = when (mode) {
                Mode.AES256GCM -> "69b21eeb63dee7bf2b1ea369dba6aab155a750941a5031afc0d4691ac550c4eb"
                Mode.CHACHA20POLY1305 -> "e4bc61e2c4081ee4b6008bd052d7662e0778e54ba81cb932dc7bf9a76ce7bb8e"
                else -> null
            }
            mac?.let { assertEquals(it, UlabWire.hex(wire.copyOfRange(44, 76))) }
            assertArrayEquals(p, UlabWire.read(ByteArrayInputStream(wire), keys("c2s"), 2).body)
        }
        assertEquals("000000000000000000000002", UlabWire.hex(UlabWire.nonce(2)))
    }

    @Test fun sharedPositiveRecordsEncodeAndDecode() {
        val scenarios = fixture("v1-positive").getJSONArray("scenarios")
        for (s in 0 until scenarios.length()) {
            val records = scenarios.getJSONObject(s).getJSONArray("records")
            for (i in 0 until records.length()) {
                val r = records.getJSONObject(i)
                val keys = keys(r.getString("direction"))
                val frame = Frame(FrameType.valueOf(r.getString("type")), Mode.valueOf(r.getString("mode")),
                    r.getLong("sequence"), r.bytes("item_id_hex"), r.getLong("index").toULong(), r.bytes("body_hex"))
                val wire = r.bytes("wire_hex")
                assertArrayEquals(wire, UlabWire.encode(frame, keys))
                val read = UlabWire.read(ByteArrayInputStream(wire), keys, frame.sequence)
                assertEquals(frame.type, read.type)
                assertEquals(frame.mode, read.mode)
                assertEquals(frame.sequence, read.sequence)
                assertEquals(frame.index, read.index)
                assertArrayEquals(frame.id, read.id)
                assertArrayEquals(frame.body, read.body)
            }
        }
    }

    @Test fun sharedNegativeRecordsAreRejected() {
        val corpus = fixture("v1-negative")
        val frames = corpus.getJSONArray("frames")
        for (i in 0 until frames.length()) {
            val r = frames.getJSONObject(i)
            assertThrows(r.toString().take(100), IOException::class.java) {
                UlabWire.read(ByteArrayInputStream(r.bytes("wire_hex")), keys(r.getString("direction")),
                    r.getLong("expected_sequence"))
            }
        }
        val handshakes = corpus.getJSONArray("handshakes")
        for (i in 0 until handshakes.length()) {
            val r = handshakes.getJSONObject(i)
            val client = r.getString("role") == "client"
            assertThrows(IOException::class.java) {
                UlabWire.handshake(ByteArrayInputStream(r.bytes("received_hex")), ByteArrayOutputStream(),
                    r.bytes("psk_hex"), client, published.bytes(if (client) "nc" else "ns"))
            }
        }
    }

    @Test fun publicVectorIsForCodecTestsOnly() {
        val qr = "ULABQR1:" + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(psk)
        for (value in listOf(qr, UlabWire.hex(psk), UlabWire.hex(psk).uppercase())) {
            assertThrows(IllegalArgumentException::class.java) { UlabWire.parsePsk(value) }
        }
    }

    @Test fun pairingUsesCanonicalUnpaddedQrAndHex() {
        val psk = UlabWire.randomBytes(32)
        val qr = "ULABQR1:" + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(psk)
        assertArrayEquals(psk, UlabWire.parsePsk(qr))
        assertArrayEquals(psk, UlabWire.parsePsk(UlabWire.hex(psk).uppercase()))
        for (bad in listOf(" " + qr, qr + "\n", qr + "=", qr.dropLast(1) + "9", "123456", "z".repeat(64))) {
            assertThrows(IllegalArgumentException::class.java) { UlabWire.parsePsk(bad) }
        }
    }
}
