package com.usblinklab.android

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Looper
import android.widget.Button
import android.widget.LinearLayout
import android.widget.Spinner
import androidx.lifecycle.ViewModelProvider
import com.usblinklab.android.core.Frame
import com.usblinklab.android.core.FrameType
import com.usblinklab.android.core.ItemMeta
import com.usblinklab.android.core.Mode
import com.usblinklab.android.core.UlabBody
import com.usblinklab.android.core.UlabWire
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.File
import java.net.Socket
import java.util.concurrent.TimeUnit

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class MainActivityTest {
    @Test fun anUnconfirmedQrDoesNotOpenTheFilePickerOrStageText() {
        Robolectric.buildActivity(MainActivity::class.java).setup().use { controller ->
            val activity = controller.get()
            val server = ViewModelProvider(activity)[TransferModel::class.java].server
            val input = activity.findViewById<android.widget.EditText>(R.id.psk)
            val qr = "ULABQR1:" + java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString(UlabWire.randomBytes(32))
            val text = activity.findViewById<Button>(R.id.send_text)
            val file = activity.findViewById<Button>(R.id.send_file)
            input.setText(qr)
            assertTrue(!text.isEnabled && !file.isEnabled)
            activity.findViewById<Button>(R.id.toggle).performClick()
            shadowOf(Looper.getMainLooper()).idle()
            assertTrue(server.localPort != null && input.text.isEmpty())
            assertTrue(!text.isEnabled && !file.isEnabled)
            server.stop()
            shadowOf(Looper.getMainLooper()).idle()
            assertTrue(text.isEnabled && file.isEnabled)
        }
    }

    @Test fun expiredQrCannotBeRearmedByPressingStart() {
        Robolectric.buildActivity(MainActivity::class.java).setup().use { controller ->
            val activity = controller.get()
            val server = ViewModelProvider(activity)[TransferModel::class.java].server
            val input = activity.findViewById<android.widget.EditText>(R.id.psk)
            val qr = "ULABQR1:" + java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString(UlabWire.randomBytes(32))
            input.setText(qr)
            shadowOf(Looper.getMainLooper()).idleFor(120, TimeUnit.SECONDS)
            activity.findViewById<Button>(R.id.toggle).performClick()
            assertEquals(null, server.localPort)
            assertTrue(input.text.isEmpty())
        }
    }

    @Test fun selectedFileIsQueuedWithItsOriginalModeAfterRecreation() {
        Robolectric.buildActivity(MainActivity::class.java).setup().use { controller ->
            val activity = controller.get()
            val server = ViewModelProvider(activity)[TransferModel::class.java].server
            val key = UlabWire.randomBytes(32)
            server.start(UlabWire.hex(key))
            activity.findViewById<Spinner>(R.id.mode).setSelection(Mode.HMACSHA256.ordinal)
            activity.findViewById<Button>(R.id.send_file).performClick()
            val request = shadowOf(activity).nextStartedActivityForResult.requestCode
            val file = File(activity.cacheDir, "selected.bin").apply { writeText("file payload") }

            val recreated = controller.recreate().get()
            recreated.findViewById<Spinner>(R.id.mode).setSelection(Mode.AES256GCM.ordinal)
            val result = Intent().setData(Uri.fromFile(file))
            assertTrue(recreated.activityResultRegistry.dispatchResult(request, Activity.RESULT_OK, result))

            Socket("127.0.0.1", checkNotNull(server.localPort)).use { socket ->
                socket.soTimeout = 5000
                val (_, read) = UlabWire.handshake(socket.getInputStream(), socket.getOutputStream(), key, true)
                val open = UlabWire.read(socket.getInputStream(), read, 0)
                assertEquals(FrameType.OPEN, open.type)
                assertEquals(Mode.HMACSHA256, open.mode)
            }
        }
    }

    @Test fun selectedExportWritesTheSameHistoryItemAfterRecreation() {
        Robolectric.buildActivity(MainActivity::class.java).setup().use { controller ->
            val activity = controller.get()
            val payload = "received file".toByteArray()
            val mode = Mode.AES256GCM
            val id = UlabWire.randomBytes(16)
            val meta = ItemMeta("file", "received.bin", "application/octet-stream", payload.size.toLong())
            val server = ViewModelProvider(activity)[TransferModel::class.java].server
            val key = UlabWire.randomBytes(32)
            server.start(UlabWire.hex(key))
            Socket("127.0.0.1", checkNotNull(server.localPort)).use { socket ->
                socket.soTimeout = 5000
                val input = socket.getInputStream()
                val output = socket.getOutputStream()
                val (write, read) = UlabWire.handshake(input, output, key, true)
                fun send(type: FrameType, seq: Long, bytes: ByteArray, index: ULong = 0u) =
                    output.write(UlabWire.encode(Frame(type, mode, seq, id, index, bytes), write))
                send(FrameType.OPEN, 0, UlabBody.json("mode" to mode.ordinal))
                assertEquals("ready", UlabBody.validate(UlabWire.read(input, read, 0))["stage"])
                send(FrameType.META, 1, meta.body())
                send(FrameType.DATA, 2, payload)
                send(FrameType.END, 3, UlabBody.json("bytes" to payload.size,
                    "chunks" to 1, "sha256" to UlabWire.hex(UlabWire.sha256(payload))), 1u)
                assertEquals("complete", UlabBody.validate(UlabWire.read(input, read, 1))["stage"])
            }
            val history = activity.findViewById<LinearLayout>(R.id.history)
            await { history.childCount > 0 }
            val card = history.getChildAt(0) as LinearLayout
            (card.getChildAt(2) as Button).performClick()
            val request = shadowOf(activity).nextStartedActivityForResult.requestCode

            val recreated = controller.recreate().get()
            val destination = File(activity.cacheDir, "destination.bin").apply { createNewFile() }
            val result = Intent().setData(Uri.fromFile(destination))
            assertTrue(recreated.activityResultRegistry.dispatchResult(request, Activity.RESULT_OK, result))
            await { destination.length() == payload.size.toLong() }
            assertArrayEquals(payload, destination.readBytes())
        }
    }

    private fun await(condition: () -> Boolean) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (!condition() && System.nanoTime() < deadline) {
            shadowOf(Looper.getMainLooper()).idle()
            Thread.sleep(10)
        }
        assertTrue("Operation did not finish", condition())
    }
}
