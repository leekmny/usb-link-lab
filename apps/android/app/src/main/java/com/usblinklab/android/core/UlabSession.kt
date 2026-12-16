package com.usblinklab.android.core

import java.io.EOFException
import java.io.FileInputStream
import java.io.PushbackInputStream
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.MessageDigest
import java.util.concurrent.TimeUnit.NANOSECONDS
import kotlin.concurrent.thread

internal class UlabSession(
    private val socket: Socket,
    private val store: UlabStore,
    private val takeJob: ((Job) -> Boolean) -> Job?,
    private val finished: (Job, Boolean) -> Unit,
    private val received: (ReceivedItem) -> Unit,
    private val authenticated: () -> Unit,
    private val interrupted: () -> Unit,
    private val client: Boolean = false,
    private val nanoTime: () -> Long = System::nanoTime,
) {
    private val gate = Object()
    private val zero = ByteArray(16)
    private val controls = ArrayDeque<Control>()
    private val outgoingIds = hashSetOf<String>()
    private val incomingIds = hashSetOf<String>()
    private var outgoing: Outgoing? = null
    private var incoming: Receiving? = null
    private var sent = 0L
    private var sentBytes = 0L
    private var peerCompleteWritten = 0
    private var pendingComplete = 0
    private var writingComplete = false
    private var draining = false
    private var requestStarted = false
    private var requestWritten = false
    private var peerRequest = false
    private var readyStarted = false
    private var readyWritten = false
    private var peerReady = false
    private var drainDeadline = 0L
    private var writeDeadline = 0L
    private var endedNormally = false
    @Volatile private var closed = false

    private enum class Phase { WAIT_READY, SEND, WAIT_COMPLETE }

    private class Outgoing(val job: Job, val id: ByteArray) {
        var phase = Phase.WAIT_READY
        var deadline = 0L
        var input: FileInputStream? = null
        val digest: MessageDigest = MessageDigest.getInstance("SHA-256")
        var chunks = 0uL
        var count = 0L
    }

    private class Receiving(val id: ByteArray, val mode: Mode, var deadline: Long) {
        var staged: UlabStore.Incoming? = null
        var readyStarted = false
    }

    private enum class Effect { NONE, OPEN, END, ITEM_READY, COMPLETE, REQUEST, READY }
    private data class Control(val frame: Frame, val effect: Effect = Effect.NONE, val owner: Outgoing? = null)

    var invitationConsumed = false
        private set

    fun run(psk: ByteArray, invitationDeadline: Long? = null) {
        var writer: Thread? = null
        var watchdog: Thread? = null
        try {
            socket.tcpNoDelay = true
            val input = if (invitationDeadline == null) socket.getInputStream() else {
                // Only a complete ULAB0001 consumes the invitation. Replay it into the regular handshake.
                val stream = PushbackInputStream(socket.getInputStream(), 8)
                val end = minOf(deadline(5000), invitationDeadline)
                val prefix = UlabWire.readInvitationPrefix(stream) { setReadDeadline(end) }
                checkWire(nanoTime() < end, "Invitation prefix timed out")
                invitationConsumed = true
                stream.unread(prefix)
                stream
            }
            val output = socket.getOutputStream()
            val handshakeDeadline = deadline(UlabWire.DEADLINE_MS.toLong())
            val (outKey, inKey) = UlabWire.handshake(input, output, psk, client,
                beforeRead = { setReadDeadline(handshakeDeadline) })
            socket.soTimeout = 0
            authenticated()
            writer = thread(name = "ULAB writer") {
                try {
                    while (!closed) {
                        val next = synchronized(gate) {
                            val candidate = nextFrame()
                            if (candidate == null) {
                                gate.wait(100)
                                null
                            } else {
                                checkWire(sent < UlabWire.SESSION_LIMIT &&
                                    sentBytes + candidate.frame.body.size <= UlabWire.SESSION_LIMIT, "Writer budget exceeded")
                                sentBytes += candidate.frame.body.size
                                writeDeadline = transferDeadline()
                                candidate.copy(frame = candidate.frame.copy(sequence = sent++))
                            }
                        } ?: continue
                        output.write(UlabWire.encode(next.frame, outKey))
                        output.flush()
                        synchronized(gate) { written(next) }
                    }
                } catch (_: Exception) {
                    close()
                }
            }
            watchdog = thread(name = "ULAB deadlines") {
                try {
                    while (!closed) {
                        Thread.sleep(100)
                        synchronized(gate) { if (expired()) close() }
                    }
                } catch (_: InterruptedException) {
                    // Session cleanup has already started.
                }
            }
            var seq = 0L
            var bytes = 0L
            var frameDeadline = 0L
            while (!closed) {
                val frame = UlabWire.read(input, inKey, seq,
                    frameStarted = { frameDeadline = deadline(UlabWire.DEADLINE_MS.toLong()) },
                    beforeRead = { setReadDeadline(frameDeadline) })
                socket.soTimeout = 0
                seq++
                bytes += frame.body.size
                checkWire(bytes <= UlabWire.SESSION_LIMIT, "Peer body budget exceeded")
                synchronized(gate) {
                    checkWire(!closed && !expired(), "Session is closed or timed out")
                    handle(frame)
                    gate.notifyAll()
                }
            }
        } catch (_: EOFException) {
            synchronized(gate) {
                // The client owns close after the two READY records. It may close
                // before our writer reacquires the lock to record its completed write.
                if (readyStarted && peerReady) endedNormally = true
            }
        } catch (_: Exception) {
            // No detailed error is sent for authentication or framing failures.
        } finally {
            close()
            watchdog?.interrupt()
            writer?.join()
            synchronized(gate) {
                incoming?.staged?.close()
                if (!endedNormally) interrupted()
                outgoing?.let {
                    runCatching { it.input?.close() }
                    finished(it.job, false)
                }
            }
        }
    }

    fun close() {
        closed = true
        runCatching { socket.close() }
    }

    private fun setReadDeadline(end: Long) {
        val remaining = end - nanoTime()
        if (remaining <= 0) throw SocketTimeoutException("Record timed out")
        socket.soTimeout = (NANOSECONDS.toMillis(remaining) + 1).toInt()
    }

    private fun expired(): Boolean {
        val now = nanoTime()
        return listOfNotNull(outgoing?.deadline, incoming?.deadline, drainDeadline, writeDeadline)
            .any { it != 0L && now - it >= 0 }
    }

    private fun nextFrame(): Control? {
        if (controls.isNotEmpty()) {
            val ctl = controls.removeFirst()
            if (ctl.effect == Effect.COMPLETE) writingComplete = true
            if (ctl.effect == Effect.ITEM_READY) incoming?.readyStarted = true
            return ctl
        }
        if (!draining && outgoing == null) {
            val job = takeJob {
                val allowed = outgoingIds.size < UlabWire.ITEM_LIMIT && canAdmit(sentBytes, sent, it.meta.size, peerCompleteWritten)
                if (!allowed) draining = true
                allowed
            }
            if (job != null) {
                var id: ByteArray
                do {
                    id = UlabWire.randomBytes(16)
                } while (id.contentEquals(zero) || !outgoingIds.add(UlabWire.hex(id)))
                val out = Outgoing(job, id)
                outgoing = out
                return Control(frame(FrameType.OPEN, job.mode, id, "mode" to job.mode.ordinal), Effect.OPEN, out)
            }
        }
        if (draining && !requestStarted) {
            requestStarted = true
            return Control(drain("request"), Effect.REQUEST)
        }
        if (requestWritten && outgoing == null && incoming == null && pendingComplete == 0) {
            if (peerRequest && !readyStarted) {
                readyStarted = true
                return Control(drain("ready"), Effect.READY)
            }
        }
        return outgoing?.takeIf { it.phase == Phase.SEND }?.let(::nextContent)
    }

    private fun nextContent(out: Outgoing): Control {
        val (mode, meta, file) = out.job
        val source = out.input ?: return Control(
            Frame(FrameType.META, mode, 0, out.id, 0u, meta.body()).also {
                out.input = FileInputStream(file)
            },
        )
        if (out.count < meta.size) {
            val bytes = source.exact(minOf(UlabWire.CHUNK.toLong(), meta.size - out.count).toInt())
            out.count += bytes.size
            out.digest.update(bytes)
            return Control(Frame(FrameType.DATA, mode, 0, out.id, out.chunks++, bytes))
        }
        source.close()
        out.phase = Phase.WAIT_COMPLETE
        out.deadline = 0
        val body = UlabBody.json("bytes" to out.count, "chunks" to out.chunks, "sha256" to UlabWire.hex(out.digest.digest()))
        return Control(Frame(FrameType.END, mode, 0, out.id, out.chunks, body), Effect.END, out)
    }

    private fun written(message: Control) {
        writeDeadline = 0
        when (message.effect) {
            Effect.OPEN -> message.owner?.takeIf { outgoing === it && it.phase == Phase.WAIT_READY }?.deadline = transferDeadline()
            Effect.END -> message.owner?.takeIf { outgoing === it }?.deadline = transferDeadline()
            Effect.ITEM_READY -> Unit
            Effect.COMPLETE -> {
                pendingComplete--
                writingComplete = false
                peerCompleteWritten++
            }
            Effect.REQUEST -> requestWritten = true
            Effect.READY -> {
                readyWritten = true
                finishDrain()
            }
            Effect.NONE -> if (message.frame.type in listOf(FrameType.META, FrameType.DATA)) {
                outgoing?.deadline = transferDeadline()
            }
        }
        updateDrainDeadline()
    }

    private fun handle(frame: Frame) {
        val body = if (frame.type == FrameType.DATA) emptyMap() else UlabBody.validate(frame)
        when (frame.type) {
            FrameType.OPEN -> {
                checkWire(!peerRequest && incoming == null &&
                    pendingComplete == (if (writingComplete) 1 else 0), "OPEN conflicts with incoming state")
                checkWire(incomingIds.size < UlabWire.ITEM_LIMIT && incomingIds.add(UlabWire.hex(frame.id)), "Invalid new item ID")
                incoming = Receiving(frame.id, frame.mode, transferDeadline())
                controls.add(Control(ack(frame, "ready"), Effect.ITEM_READY))
            }
            FrameType.META, FrameType.DATA, FrameType.END -> {
                val item = incoming ?: throw WireException("Content without OPEN")
                checkWire(item.readyStarted && item.id.contentEquals(frame.id) && item.mode == frame.mode,
                    "Unexpected content or changed item ID/mode")
                if (frame.type == FrameType.META) {
                    checkWire(item.staged == null, "Repeated META")
                    item.staged = store.receive(frame.mode, UlabBody.meta(body))
                } else {
                    val staged = item.staged ?: throw WireException("Content without META")
                    if (frame.type == FrameType.DATA) {
                        staged.append(frame)
                    } else {
                        val result = staged.commit(frame, body)
                        staged.close()
                        incoming = null
                        pendingComplete++
                        controls.add(Control(ack(frame, "complete"), Effect.COMPLETE))
                        received(result)
                    }
                }
                item.deadline = transferDeadline()
            }
            FrameType.ACK -> {
                val item = outgoing ?: throw WireException("ACK without active outgoing item")
                checkWire(item.id.contentEquals(frame.id) && item.job.mode == frame.mode, "ACK changed item ID or mode")
                when (body["stage"]) {
                    "ready" -> {
                        checkWire(item.phase == Phase.WAIT_READY, "Unexpected ready ACK")
                        item.phase = Phase.SEND
                        item.deadline = transferDeadline()
                    }
                    else -> {
                        checkWire(item.phase == Phase.WAIT_COMPLETE, "Unexpected complete ACK")
                        outgoing = null
                        finished(item.job, true)
                    }
                }
            }
            FrameType.DRAIN -> if (body["stage"] == "request") {
                checkWire(!peerRequest, "Duplicate DRAIN request")
                peerRequest = true
                draining = true
            } else {
                checkWire(peerRequest && requestStarted && !peerReady && outgoing == null &&
                    incoming == null && pendingComplete == (if (writingComplete) 1 else 0), "Out-of-order DRAIN ready")
                peerReady = true
                finishDrain()
            }
            FrameType.ERROR -> throw WireException("Peer closed with protocol_error")
        }
        updateDrainDeadline()
    }

    private fun updateDrainDeadline() {
        // OPEN can have been in flight when our request was written. Let item and write
        // deadlines cover the transfer through its completion ACK.
        if (!requestWritten || endedNormally || outgoing != null || incoming != null || pendingComplete != 0) {
            drainDeadline = 0
        } else if (drainDeadline == 0L) {
            drainDeadline = transferDeadline()
        }
    }

    private fun finishDrain() {
        if (readyWritten && peerReady) {
            drainDeadline = 0
            endedNormally = true
            if (client) close()
        }
    }

    private fun ack(source: Frame, stage: String) = frame(FrameType.ACK, source.mode, source.id, "stage" to stage)
    private fun drain(stage: String) = frame(FrameType.DRAIN, Mode.PLAINTEXT, zero, "stage" to stage)
    private fun frame(type: FrameType, mode: Mode, id: ByteArray, body: Pair<String, Any>) =
        Frame(type, mode, 0, id, 0u, UlabBody.json(body))

    private fun deadline(ms: Long) = nanoTime() + ms * 1_000_000
    private fun transferDeadline() = deadline(60_000)

    companion object {

        internal fun canAdmit(bytes: Long, frames: Long, size: Long, peerCompleted: Int): Boolean {
            val remaining = UlabWire.ITEM_LIMIT - peerCompleted
            val controlReserve = 6L + 2L * remaining
            val chunks = (size + UlabWire.CHUNK - 1) / UlabWire.CHUNK
            return bytes + size + controlReserve * UlabWire.JSON_LIMIT <= UlabWire.SESSION_LIMIT &&
                frames + chunks + controlReserve <= UlabWire.SESSION_LIMIT
        }
    }
}
