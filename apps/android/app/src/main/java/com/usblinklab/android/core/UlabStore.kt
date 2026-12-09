package com.usblinklab.android.core

import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.security.MessageDigest
import java.util.UUID

internal data class Job(val mode: Mode, val meta: ItemMeta, val file: File) {
    fun discard() { file.delete() }
}

data class ReceivedItem(val mode: Mode, val meta: ItemMeta, val file: File, val text: String?) {
    val id: String get() = file.parentFile!!.name
}

internal class UlabStore(root: File) {
    private val incoming = File(root, "received")
    private val staging = File(root, "outgoing")

    init {
        check(staging.isDirectory || staging.mkdirs()) { "Cannot open outgoing storage" }
        check(incoming.isDirectory || incoming.mkdirs()) { "Cannot open incoming storage" }
        staging.listFiles()?.filter { it.name.startsWith("job-") }?.forEach { it.delete() }
        incoming.listFiles()?.filter { it.name.startsWith(".partial-") }?.forEach { it.deleteRecursively() }
    }

    fun stage(
        mode: Mode, kind: String, name: String, media: String, expectedSize: Long?, input: InputStream,
    ): Job {
        UlabBody.check(ItemMeta(kind, name, media, expectedSize ?: 0))
        val limit = if (kind == "text") UlabWire.TEXT_LIMIT else UlabWire.FILE_LIMIT
        ensureSpace(staging, expectedSize ?: 0)
        val file = File.createTempFile("job-", ".bin", staging)
        try {
            var size = 0L
            FileOutputStream(file).use { output ->
                val buffer = ByteArray(UlabWire.CHUNK)
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    checkWire(size + n <= (expectedSize ?: limit), "Source exceeds its size limit")
                    ensureSpace(staging, n.toLong())
                    output.write(buffer, 0, n)
                    size += n
                }
            }
            checkWire(expectedSize == null || size == expectedSize, "Source size changed during staging")
            return Job(mode, ItemMeta(kind, name, media, size), file)
        } catch (e: Exception) {
            file.delete()
            throw e
        }
    }

    fun receive(mode: Mode, meta: ItemMeta): Incoming {
        ensureSpace(incoming, meta.size)
        val token = UUID.randomUUID().toString()
        val temporary = File(incoming, ".partial-$token")
        checkWire(temporary.mkdir(), "Cannot stage incoming item")
        try {
            return Incoming(mode, meta, temporary, File(incoming, token))
        } catch (e: Exception) {
            temporary.deleteRecursively()
            throw e
        }
    }

    fun recent(limit: Int = 30): List<ReceivedItem> = incoming.listFiles().orEmpty()
        .filter { it.isDirectory && !it.name.startsWith(".") }
        .sortedByDescending { File(it, "metadata.json").lastModified() }
        .take(limit)
        .mapNotNull { dir ->
            runCatching {
                val bytes = File(dir, "metadata.json").takeIf { it.length() <= UlabWire.JSON_LIMIT }!!.readBytes()
                val mode = Mode.entries[File(dir, "mode").inputStream().use { it.read() }]
                val meta = UlabBody.meta(UlabBody.validate(
                    Frame(FrameType.META, mode, 0, ByteArray(16), 0u, bytes)
                ))
                val file = File(dir, "content.bin")
                check(file.isFile && file.length() == meta.size)
                ReceivedItem(mode, meta, file, preview(meta, file))
            }.getOrNull()
        }

    fun exportFile(id: String): File? {
        if (runCatching { UUID.fromString(id).toString() }.getOrNull() != id) return null
        return File(File(incoming, id), "content.bin").takeIf { it.isFile }
    }

    private fun ensureSpace(directory: File, size: Long) =
        checkWire(directory.usableSpace >= size + UlabWire.JSON_LIMIT, "Insufficient storage")

    internal class Incoming(
        private val mode: Mode, val meta: ItemMeta, private val temp: File, private val final: File,
    ) : AutoCloseable {
        private val file = File(temp, "content.bin")
        private val output = FileOutputStream(file)
        private val digest = MessageDigest.getInstance("SHA-256")
        private var count = 0L
        private var index = 0uL

        fun append(frame: Frame) {
            val expected = minOf(UlabWire.CHUNK.toLong(), meta.size - count).toInt()
            checkWire(frame.index == index && expected > 0 && frame.body.size == expected, "Unexpected DATA index or length")
            output.write(frame.body)
            digest.update(frame.body)
            count += expected
            index++
        }

        fun commit(frame: Frame, end: Map<String, Any>): ReceivedItem {
            checkWire(count == meta.size && end["bytes"] == count.toULong() && frame.index == index &&
                end["sha256"] == UlabWire.hex(digest.digest()), "END count or digest mismatch")
            output.fd.sync()
            output.close()
            val text = preview(meta, file)
            FileOutputStream(File(temp, "metadata.json")).use {
                it.write(meta.body())
                it.fd.sync()
            }
            FileOutputStream(File(temp, "mode")).use {
                it.write(mode.ordinal)
                it.fd.sync()
            }
            // Publish the synced files in one same-volume filesystem operation.
            Files.move(temp.toPath(), final.toPath(), ATOMIC_MOVE)
            return ReceivedItem(mode, meta, File(final, file.name), text)
        }

        override fun close() {
            runCatching { output.close() }
            temp.deleteRecursively()
        }
    }
}

private fun preview(meta: ItemMeta, file: File): String? =
    if (meta.kind == "text") UlabBody.utf8(file.readBytes()).take(2048) else null
