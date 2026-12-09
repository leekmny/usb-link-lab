package com.usblinklab.android.core

import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import kotlin.concurrent.thread

class UlabServer(
    storage: File,
    private val onState: (State) -> Unit,
    private val onSent: (SentItem) -> Unit,
    private val onReceived: (ReceivedItem) -> Unit,
    private val port: Int = 43123,
) : AutoCloseable {
    data class State(val running: Boolean, val connected: Boolean, val paused: Boolean, val pending: Int, val status: String)
    data class SentItem(val mode: Mode, val meta: ItemMeta, val confirmed: Boolean, val text: String?)

    private val store = UlabStore(storage)
    private val queue = ArrayDeque<Job>()
    private var outstanding = 0
    private var listener: Listener? = null
    private var pairedKeyHash: ByteArray? = null
    private var paused = false
    private var disposed = false
    private var status = "Server stopped"
    private val gate = Any()

    private class Listener(val socket: ServerSocket, var saveOnAuthentication: ((ByteArray) -> Unit)?) {
        var session: UlabSession? = null
        var connected = false
    }

    val localPort: Int? get() = synchronized(gate) { listener?.socket?.localPort }
    fun recentItems() = store.recent()
    fun exportFile(id: String) = store.exportFile(id)

    fun start(pairing: String, onAuthenticated: ((ByteArray) -> Unit)? = null) {
        val psk = UlabWire.parsePsk(pairing)
        synchronized(gate) {
            check(!disposed) { "Server is closed" }
            if (listener != null) {
                psk.fill(0)
                return
            }
            val keyHash = UlabWire.sha256(psk)
            if (pairedKeyHash?.contentEquals(keyHash) == false && outstanding > 0) {
                psk.fill(0)
                throw IllegalStateException("Finish queued transfers with their current secret before changing it")
            }
            val socket = ServerSocket()
            try {
                socket.reuseAddress = true
                socket.bind(InetSocketAddress("127.0.0.1", port), 1)
            } catch (e: Exception) {
                socket.close()
                psk.fill(0)
                throw e
            }
            val current = Listener(socket, onAuthenticated)
            listener = current
            pairedKeyHash = keyHash
            paused = false
            status = "Listening on 127.0.0.1:" + socket.localPort
            publish()
            thread(name = "ULAB listener") { accept(current, psk) }
        }
    }

    fun stop() = synchronized(gate) {
        listener?.let {
            listener = null
            it.session?.close()
            runCatching { it.socket.close() }
        }
        paused = true
        status = "Server stopped"
        publish()
    }

    fun resume() = synchronized(gate) {
        if (listener != null) {
            paused = false
            status = if (listener?.connected == true) "Peer authenticated" else "Waiting for peer"
            publish()
        }
    }

    fun enqueueText(mode: Mode, value: String) {
        require(value.length <= UlabWire.TEXT_LIMIT) { "Text exceeds the 1 MiB UTF-8 limit" }
        val bytes = UlabBody.utf8(value)
        enqueue(mode, "text", "", UlabBody.TEXT_TYPE, bytes.size.toLong()) { ByteArrayInputStream(bytes) }
    }

    fun enqueueFile(mode: Mode, name: String, media: String, size: Long?, open: () -> InputStream) {
        enqueue(mode, if (media.startsWith("image/")) "image" else "file", name, media, size, open)
    }

    private fun enqueue(mode: Mode, kind: String, name: String, media: String, size: Long?, open: () -> InputStream) {
        synchronized(gate) {
            check(!disposed) { "Server is closed" }
            check(outstanding < 32) { "Queue is full (32 transfers)" }
            outstanding++
        }
        var staged: Job? = null
        try {
            val job = open().use { source ->
                store.stage(mode, kind, name, media, size, source).also { staged = it }
            }
            synchronized(gate) {
                check(!disposed) { "Server is closed" }
                queue.addLast(job)
                publish()
            }
        } catch (e: Exception) {
            staged?.discard()
            synchronized(gate) {
                outstanding--
                publish()
            }
            throw e
        }
    }

    private fun accept(current: Listener, psk: ByteArray) {
        try {
            while (!current.socket.isClosed) {
                current.socket.accept().use { socket -> serve(current, socket, psk) }
            }
        } catch (_: Exception) {
            synchronized(gate) {
                if (listener === current) {
                    listener = null
                    status = "Listener stopped"
                    publish()
                }
            }
        } finally {
            runCatching { current.socket.close() }
            psk.fill(0)
        }
    }

    private fun serve(current: Listener, socket: Socket, psk: ByteArray) {
        val session = UlabSession(socket, store,
            takeJob = { admit ->
                synchronized(gate) {
                    queue.firstOrNull()
                        ?.takeIf { listener === current && !paused && admit(it) }
                        ?.let { queue.removeFirst() }
                }
            },
            finished = { job, confirmed ->
                val text = if (job.meta.kind == "text") {
                    runCatching { UlabBody.utf8(job.file.readBytes()).take(2048) }.getOrNull()
                } else null
                job.discard()
                synchronized(gate) {
                    outstanding--
                    if (!disposed) onSent(SentItem(job.mode, job.meta, confirmed && listener === current, text))
                    publish()
                }
            },
            received = { item -> synchronized(gate) { if (!disposed) onReceived(item) } },
            authenticated = {
                synchronized(gate) {
                    check(listener === current) { "Listener stopped before authentication" }
                    current.saveOnAuthentication?.invoke(psk)
                    current.saveOnAuthentication = null
                    current.connected = true
                    status = "Peer authenticated"
                    publish()
                }
            },
            interrupted = {
                synchronized(gate) {
                    if (listener === current) {
                        if (current.connected) {
                            status = "Session interrupted"
                            paused = queue.isNotEmpty() || outstanding > 0
                        } else {
                            status = "Handshake failed"
                        }
                    }
                }
            },
        )
        synchronized(gate) {
            if (listener !== current) return
            current.session = session
        }
        session.run(psk)
        synchronized(gate) {
            current.session = null
            current.connected = false
            if (listener === current) {
                if (status == "Peer authenticated") status = "Waiting for peer"
                publish()
            }
        }
    }

    private fun publish() {
        if (!disposed) onState(State(listener != null, listener?.connected == true, paused, outstanding, status))
    }

    override fun close() = synchronized(gate) {
        disposed = true
        stop()
        while (queue.isNotEmpty()) {
            queue.removeFirst().discard()
            outstanding--
        }
    }
}
