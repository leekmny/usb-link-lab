package com.usblinklab.android.core

import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.net.Socket
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

class UlabSessionTest {
    @get:Rule val temp = TemporaryFolder()
    private val psk = UlabWire.unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")

    @Test fun sendsAndReceivesSimultaneouslyAcrossAllModes() {
        val states = LinkedBlockingQueue<UlabServer.State>()
        val received = LinkedBlockingQueue<ReceivedItem>()
        val sent = LinkedBlockingQueue<UlabServer.SentItem>()
        val clientDone = LinkedBlockingQueue<Pair<Mode, Boolean>>()
        val clientReceived = LinkedBlockingQueue<ReceivedItem>()
        val clientJobs = ArrayDeque<Job>()
        val store = UlabStore(temp.newFolder())
        val binary = ByteArray(65_537) { (it % 251).toByte() }
        val text = "x".repeat(65_535) + "\uC548\uB155, USB!\n"
        UlabServer(temp.newFolder(), { states.add(it) }, { sent.add(it) }, { received.add(it) }, 0).use { server ->
            for (mode in Mode.entries) {
                server.enqueueText(mode, text)
                clientJobs.add(store.stage(mode, "file", "blob.bin", "application/octet-stream",
                    binary.size.toLong(), ByteArrayInputStream(binary)))
            }
            server.enqueueFile(Mode.HMACSHA256, "empty.bin", "application/octet-stream", 0) {
                ByteArrayInputStream(byteArrayOf())
            }
            server.start(UlabWire.hex(psk))
            Socket("127.0.0.1", checkNotNull(server.localPort)).use { socket ->
                val client = UlabSession(socket, store,
                    takeJob = { admit -> clientJobs.firstOrNull()?.takeIf(admit)?.let { clientJobs.removeFirst() } },
                    finished = { job, complete -> job.discard(); clientDone.add(job.mode to complete) },
                    received = { clientReceived.add(it) },
                    authenticated = {}, interrupted = {}, client = true)
                val worker = thread { client.run(psk) }
                try {
                    for (mode in Mode.entries) {
                        val serverItem = received.await()
                        val clientItem = clientReceived.await()
                        assertEquals(mode, serverItem.mode)
                        assertEquals(mode, clientItem.mode)
                        assertArrayEquals(binary, serverItem.file.readBytes())
                        assertEquals(text, clientItem.file.readText())
                        assertEquals(mode to true, clientDone.await())
                        assertTrue(sent.await().confirmed)
                    }
                    assertEquals(0, clientReceived.await().file.length())
                    assertTrue(sent.await().confirmed)
                    assertEquals(4, server.recentItems().size)
                } finally {
                    client.close()
                    worker.join(5000)
                    assertFalse(worker.isAlive)
                }
            }
        }
    }

    @Test fun thirtyThirdQueueEntryIsRejectedAndActiveJobCounts() {
        val sent = LinkedBlockingQueue<UlabServer.SentItem>()
        UlabServer(temp.newFolder(), {}, { sent.add(it) }, {}, 0).use { server ->
            repeat(32) { server.enqueueText(Mode.PLAINTEXT, "job $it") }
            assertThrows(IllegalStateException::class.java) { server.enqueueText(Mode.AES256GCM, "too many") }
            server.start(UlabWire.hex(psk))
            Socket("127.0.0.1", checkNotNull(server.localPort)).use { socket ->
                val (_, read) = UlabWire.handshake(socket.getInputStream(), socket.getOutputStream(), psk, true)
                assertEquals(FrameType.OPEN, UlabWire.read(socket.getInputStream(), read, 0).type)
                assertThrows(IllegalStateException::class.java) { server.enqueueText(Mode.AES256GCM, "still full") }
            }
            assertFalse(sent.await().confirmed)
        }
    }

    @Test fun disconnectDropsPartialFileAndLeavesPendingQueuePaused() {
        val states = LinkedBlockingQueue<UlabServer.State>()
        val sent = LinkedBlockingQueue<UlabServer.SentItem>()
        val root = temp.newFolder()
        val id = UlabWire.randomBytes(16)
        UlabServer(root, { states.add(it) }, { sent.add(it) }, {}, 0).use { server ->
            server.enqueueText(Mode.AES256GCM, "interrupted")
            server.enqueueText(Mode.HMACSHA256, "pending")
            server.start(UlabWire.hex(psk))
            Socket("127.0.0.1", checkNotNull(server.localPort)).use { socket ->
                val input = socket.getInputStream()
                val output = socket.getOutputStream()
                val (write, read) = UlabWire.handshake(input, output, psk, true)
                assertEquals(FrameType.OPEN, UlabWire.read(input, read, 0).type)
                val mode = Mode.AES256GCM
                output.write(UlabWire.encode(Frame(FrameType.OPEN, mode, 0, id, 0u, UlabBody.json("mode" to 1)), write))
                assertEquals(FrameType.ACK, UlabWire.read(input, read, 1).type)
                val meta = ItemMeta("file", "p.bin", "application/octet-stream", 65_537)
                output.write(UlabWire.encode(Frame(FrameType.META, mode, 1, id, 0u, meta.body()), write))
                output.write(UlabWire.encode(Frame(FrameType.DATA, mode, 2, id, 0u, ByteArray(65_536)), write))
            }
            assertFalse(sent.await().confirmed)
            var state: UlabServer.State
            do { state = states.await() } while (!state.paused || state.connected || state.pending != 1)
            assertTrue(root.resolve("received").listFiles().orEmpty().isEmpty())
            Socket("127.0.0.1", checkNotNull(server.localPort)).use { socket ->
                socket.soTimeout = 3000
                val (_, read) = UlabWire.handshake(socket.getInputStream(), socket.getOutputStream(), psk, true)
                server.resume()
                val next = UlabWire.read(socket.getInputStream(), read, 0)
                assertEquals(Mode.HMACSHA256, next.mode)
            }
        }
    }

    @Test fun peerRequestedDrainClosesAndAllowsFreshSession() {
        UlabServer(temp.newFolder(), {}, {}, {}, 0).use { server ->
            server.start(UlabWire.hex(psk))
            val port = checkNotNull(server.localPort)
            Socket("127.0.0.1", port).use { socket ->
                socket.soTimeout = 5000
                val input = socket.getInputStream()
                val output = socket.getOutputStream()
                val (write, read) = UlabWire.handshake(input, output, psk, true)
                fun sendDrain(stage: String, seq: Long) = output.write(UlabWire.encode(
                    Frame(FrameType.DRAIN, Mode.PLAINTEXT, seq, ByteArray(16), 0u, UlabBody.json("stage" to stage)), write))
                sendDrain("request", 0)
                assertEquals("request", UlabBody.validate(UlabWire.read(input, read, 0))["stage"])
                sendDrain("ready", 1)
                assertEquals("ready", UlabBody.validate(UlabWire.read(input, read, 1))["stage"])
            }
            server.enqueueText(Mode.HMACSHA256, "fresh")
            Socket("127.0.0.1", port).use { socket ->
                socket.soTimeout = 5000
                val (_, read) = UlabWire.handshake(socket.getInputStream(), socket.getOutputStream(), psk, true)
                assertEquals(FrameType.OPEN, UlabWire.read(socket.getInputStream(), read, 0).type)
            }
        }
    }

    @Test fun reservesExactWriterBudgetBeforeAdmittingAnItem() {
        val reserve = (6L + 2 * UlabWire.ITEM_LIMIT) * UlabWire.JSON_LIMIT
        assertTrue(UlabSession.canAdmit(UlabWire.SESSION_LIMIT - reserve - 1, 0, 1, 0))
        assertFalse(UlabSession.canAdmit(UlabWire.SESSION_LIMIT - reserve, 0, 1, 0))
        assertFalse(UlabSession.canAdmit(0, UlabWire.SESSION_LIMIT - 6 - 2 * UlabWire.ITEM_LIMIT, 1, 0))
    }

    @Test fun plaintextNeedsMatchingHashButCanBeModifiedWithItsHash() {
        val root = temp.newFolder()
        val received = LinkedBlockingQueue<ReceivedItem>()
        val original = "actual".toByteArray()
        val modified = "forged".toByteArray()
        UlabServer(root, {}, {}, { received.add(it) }, 0).use { server ->
            server.start(UlabWire.hex(psk))
            for (hashInput in listOf(original, modified)) {
                Socket("127.0.0.1", checkNotNull(server.localPort)).use { socket ->
                    socket.soTimeout = 5000
                    val input = socket.getInputStream()
                    val output = socket.getOutputStream()
                    val (write, read) = UlabWire.handshake(input, output, psk, true)
                    val id = UlabWire.randomBytes(16)
                    fun send(type: FrameType, seq: Long, bytes: ByteArray, index: ULong = 0u) =
                        output.write(UlabWire.encode(Frame(type, Mode.PLAINTEXT, seq, id, index, bytes), write))
                    send(FrameType.OPEN, 0, UlabBody.json("mode" to 0))
                    assertEquals("ready", UlabBody.validate(UlabWire.read(input, read, 0))["stage"])
                    send(FrameType.META, 1, ItemMeta("text", "", UlabBody.TEXT_TYPE, modified.size.toLong()).body())
                    send(FrameType.DATA, 2, modified)
                    send(FrameType.END, 3, UlabBody.json("bytes" to modified.size, "chunks" to 1,
                        "sha256" to UlabWire.hex(UlabWire.sha256(hashInput))), 1u)
                    if (hashInput === original) {
                        assertEquals(-1, input.read())
                        assertTrue(received.isEmpty())
                        assertTrue(server.recentItems().isEmpty())
                    } else {
                        assertEquals("complete", UlabBody.validate(UlabWire.read(input, read, 1))["stage"])
                        val item = received.await()
                        assertEquals(Mode.PLAINTEXT, item.mode)
                        assertArrayEquals(modified, item.file.readBytes())
                        assertEquals(Mode.PLAINTEXT, server.recentItems().single().mode)
                    }
                }
            }
        }
    }

    @Test fun metadataWriteFailureAbortsWithoutPublishingTheItem() {
        val root = temp.newFolder()
        val store = UlabStore(root)
        val id = UlabWire.randomBytes(16)
        val mode = Mode.HMACSHA256
        val meta = ItemMeta("file", "empty.bin", "application/octet-stream", 0)
        store.receive(mode, meta).use { stage ->
            val tempDir = root.resolve("received").listFiles().orEmpty().single()
            assertTrue(tempDir.resolve("metadata.json").mkdir())
            val end = Frame(FrameType.END, mode, 0, id, 0u, UlabBody.json("bytes" to 0, "chunks" to 0,
                "sha256" to UlabWire.hex(UlabWire.sha256(byteArrayOf()))))
            assertThrows(java.io.IOException::class.java) { stage.commit(end, UlabBody.validate(end)) }
            assertTrue(store.recent().isEmpty())
        }
        assertTrue(root.resolve("received").listFiles().orEmpty().isEmpty())
    }

    private fun <T> LinkedBlockingQueue<T>.await(): T = checkNotNull(poll(10, TimeUnit.SECONDS)) {
        "No transfer event arrived"
    }
}
