package com.usblinklab.android.core

import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

class UlabServer @JvmOverloads constructor(
    storage: File,
    private val onState: (State) -> Unit,
    private val onSent: (SentItem) -> Unit,
    private val onReceived: (ReceivedItem) -> Unit,
    private val port: Int = 43123,
    private val nanoTime: () -> Long = System::nanoTime,
) : AutoCloseable {
    data class State(
        val running: Boolean, val connected: Boolean, val paused: Boolean, val pending: Int, val status: String,
        val enrolling: Boolean = false,
    )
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

    companion object {
        const val INVITATION_MS = 120_000L
    }

    private class Listener(
        val socket: ServerSocket,
        var saveOnAuthentication: ((ByteArray) -> Unit)?,
        var invitationDeadline: Long?,
    ) {
        var session: UlabSession? = null
        var connected = false
    }

    val localPort: Int? get() = synchronized(gate) { listener?.socket?.localPort }
    fun recentItems() = store.recent()
    fun exportFile(id: String) = store.exportFile(id)

    fun start(pairing: String, onAuthenticated: ((ByteArray) -> Unit)? = null) =
        start(pairing, onAuthenticated, nanoTime())

    internal fun start(pairing: String, onAuthenticated: ((ByteArray) -> Unit)?, invitationStartedAt: Long) {
        val deadline = if (onAuthenticated != null || pairing.startsWith(UlabWire.QR)) {
            (invitationStartedAt + TimeUnit.MILLISECONDS.toNanos(INVITATION_MS)).also {
                check(nanoTime() < it) { "Invitation expired. Request a new invitation." }
            }
        } else null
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
            val current = Listener(socket, onAuthenticated, deadline)
            listener = current
            if (deadline == null) pairedKeyHash = keyHash
            paused = false
            status = if (deadline == null) "Listening on 127.0.0.1:" + socket.localPort
                else "Waiting for Windows to authenticate the invitation"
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
            check(listener?.invitationDeadline == null) { "Wait for pairing to finish before queuing a transfer" }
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
                val deadline = current.invitationDeadline
                current.socket.soTimeout = if (deadline == null) 0 else {
                    val remaining = deadline - nanoTime()
                    if (remaining <= 0) throw SocketTimeoutException()
                    TimeUnit.NANOSECONDS.toMillis(remaining).toInt() + 1
                }
                current.socket.accept().use { socket -> serve(current, socket, psk) }
            }
        } catch (error: Exception) {
            synchronized(gate) {
                if (listener === current) {
                    current.socket.close()
                    listener = null
                    status = if (error is SocketTimeoutException) "Invitation expired. Request a new invitation."
                        else "Listener stopped"
                    publish()
                }
            }
        } finally {
            runCatching { current.socket.close() }
            psk.fill(0)
        }
    }

    private fun serve(current: Listener, socket: Socket, psk: ByteArray) {
        val session = UlabSession(socket, store, nanoTime = nanoTime,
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
                    current.invitationDeadline = null
                    pairedKeyHash = UlabWire.sha256(psk)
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
        session.run(psk, current.invitationDeadline)
        synchronized(gate) {
            current.session = null
            current.connected = false
            if (listener === current) {
                if (current.invitationDeadline != null && session.invitationConsumed) {
                    current.socket.close()
                    listener = null
                    status = "Handshake failed. Request a new invitation."
                } else if (current.invitationDeadline != null) {
                    status = "Waiting for Windows to authenticate the invitation"
                } else if (status == "Peer authenticated") status = "Waiting for peer"
                publish()
            }
        }
    }

    private fun publish() {
        if (!disposed) onState(State(listener != null, listener?.connected == true, paused, outstanding, status,
            enrolling = listener?.invitationDeadline != null))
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
