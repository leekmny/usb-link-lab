package com.usblinklab.android

import android.app.Application
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PersistableBundle
import android.os.SystemClock
import android.provider.OpenableColumns
import android.view.View
import android.view.WindowManager
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.widget.doAfterTextChanged
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.ViewModelProvider
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import com.usblinklab.android.core.ItemMeta
import com.usblinklab.android.core.Mode
import com.usblinklab.android.core.ReceivedItem
import com.usblinklab.android.core.UlabServer
import com.usblinklab.android.core.UlabWire
import java.io.File
import java.io.IOException
import java.util.concurrent.Executors

class MainActivity : ComponentActivity() {
    private lateinit var transfers: TransferModel
    private val server get() = transfers.server
    private lateinit var pairing: PairingKey
    private lateinit var secret: EditText
    private lateinit var mode: Spinner
    private lateinit var status: TextView
    private lateinit var toggle: Button
    private lateinit var resume: Button
    private lateinit var history: LinearLayout
    private lateinit var sendText: Button
    private lateinit var sendFile: Button
    private var running = false
    private var staging = false
    private var qrStartedAt: Long? = null
    private val expireQr = Runnable {
        secret.text.clear()
        restorePairing()
        message("Invitation expired. Request a new invitation.")
    }
    private var pickerMode: Mode? = null
    private var exportItemId: String? = null

    private val scan = registerForActivityResult(ScanContract()) { result ->
        result.contents?.let {
            try {
                require(it.startsWith(UlabWire.QR)) { "Scan a USBLinkLab invitation" }
                UlabWire.parsePsk(it).fill(0)
                secret.setText(it)
            } catch (e: IllegalArgumentException) {
                message(e.message ?: "Invalid pairing QR")
            }
        }
    }

    private val openDocument = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        val selected = pickerMode
        pickerMode = null
        if (uri != null && selected != null) {
            stage {
                val (name, size) = fileDetails(uri)
                val media = contentResolver.getType(uri) ?: "application/octet-stream"
                server.enqueueFile(selected, name, media, size) {
                    contentResolver.openInputStream(uri) ?: throw IOException("Cannot open selected file")
                }
            }
        }
    }

    private val createDocument = registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val itemId = exportItemId
        exportItemId = null
        if (uri != null && itemId != null) {
            work {
                val file = server.exportFile(itemId) ?: throw IOException("The item is no longer available")
                val output = contentResolver.openOutputStream(uri, "wt") ?: throw IOException("Cannot export item")
                output.use { sink -> file.inputStream().use { source -> source.copyTo(sink) } }
                ui { message("Item exported") }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        pickerMode = savedInstanceState?.getString("pickerMode")?.let { name ->
            Mode.entries.firstOrNull { it.name == name }
        }
        exportItemId = savedInstanceState?.getString("exportItemId")
        transfers = ViewModelProvider(this)[TransferModel::class.java]
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        setContentView(R.layout.activity_main)
        val screen = findViewById<View>(R.id.screen)
        ViewCompat.setOnApplyWindowInsetsListener(screen) { view, insets ->
            val sides = insets.getInsets(WindowInsetsCompat.Type.systemBars() or
                WindowInsetsCompat.Type.displayCutout() or WindowInsetsCompat.Type.ime())
            view.setPadding(sides.left, sides.top, sides.right, sides.bottom)
            insets
        }
        secret = findViewById(R.id.psk)
        sendText = findViewById(R.id.send_text)
        sendFile = findViewById(R.id.send_file)
        secret.doAfterTextChanged { value ->
            secret.removeCallbacks(expireQr)
            qrStartedAt = if (value?.startsWith(UlabWire.QR) == true) {
                secret.postDelayed(expireQr, UlabServer.INVITATION_MS)
                SystemClock.elapsedRealtimeNanos()
            } else null
            updateSendButtons()
        }
        mode = findViewById(R.id.mode)
        status = findViewById(R.id.status)
        toggle = findViewById(R.id.toggle)
        resume = findViewById(R.id.resume_queue)
        history = findViewById(R.id.history)
        pairing = PairingKey(this)
        restorePairing()

        val scanButton = findViewById<Button>(R.id.scan)
        val generate = findViewById<Button>(R.id.generate)
        val copy = findViewById<Button>(R.id.copy)
        val input = findViewById<EditText>(R.id.message)
        mode.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item,
            Mode.entries.map { it.label() })
        mode.setSelection(Mode.AES256GCM.ordinal)
        transfers.observe(
            onState = { ui {
                val state = transfers.state
                if (running && !state.running) restorePairing()
                running = state.running
                status.text = state.status + "\n" + state.pending + " outstanding / 32" +
                    if (state.paused && state.pending > 0) " · Queue paused" else ""
                toggle.text = if (running) "Stop server" else "Start server"
                resume.visibility = if (running && state.paused) View.VISIBLE else View.GONE
                secret.isEnabled = !running
                scanButton.isEnabled = !running
                generate.isEnabled = !running
                copy.isEnabled = !running
                updateSendButtons()
            } },
            onSent = { sent -> ui {
                val result = if (sent.confirmed) "Sent · Complete" else "Sent · Delivery unconfirmed"
                card(result, sent.mode, sent.meta, sent.text)
            } },
            onReceived = { item -> ui { received(item) } },
        )
        work { server.recentItems().asReversed().forEach { item -> ui { received(item) } } }

        generate.setOnClickListener {
            val key = UlabWire.randomBytes(32)
            secret.setText(UlabWire.hex(key))
            key.fill(0)
        }
        copy.setOnClickListener {
            runCatching {
                require(qrStartedAt == null) { "QR invitations cannot be copied" }
                UlabWire.parsePsk(secret.text.toString())
            }.onSuccess { key ->
                val clip = ClipData.newPlainText("USBLinkLab pairing secret", UlabWire.hex(key))
                key.fill(0)
                if (Build.VERSION.SDK_INT >= 24) {
                    clip.description.extras = PersistableBundle().apply {
                        putBoolean(if (Build.VERSION.SDK_INT >= 33) ClipDescription.EXTRA_IS_SENSITIVE
                            else "android.content.extra.IS_SENSITIVE", true)
                    }
                }
                getSystemService(ClipboardManager::class.java).setPrimaryClip(clip)
                message("Pairing secret copied")
            }.onFailure { message(it.message ?: "Invalid pairing secret") }
        }
        scanButton.setOnClickListener {
            scan.launch(ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                .setPrompt("Scan the USBLinkLab pairing QR").setBeepEnabled(false))
        }
        toggle.setOnClickListener {
            if (running) {
                android.app.AlertDialog.Builder(this).setMessage(
                    "Stopping interrupts sending and receiving. Unsent queued transfers stay paused until you restart."
                ).setNegativeButton("Keep running", null)
                    .setPositiveButton("Stop server") { _, _ ->
                        server.stop()
                    }.show()
            } else {
                val value = secret.text.toString()
                try {
                    val saved = runCatching { pairing.restore() }.getOrNull()
                    val known = try {
                        saved != null && value.equals(UlabWire.hex(saved), ignoreCase = true)
                    } finally {
                        saved?.fill(0)
                    }
                    if (known) server.start(value) else {
                        server.start(value, pairing::save, qrStartedAt ?: SystemClock.elapsedRealtimeNanos())
                        secret.text.clear()
                    }
                } catch (e: Exception) {
                    message(e.message ?: "Cannot start server")
                }
            }
        }
        resume.setOnClickListener { server.resume() }
        sendText.setOnClickListener {
            val selected = selectedMode()
            val value = input.text.toString()
            stage {
                server.enqueueText(selected, value)
                ui { if (input.text.toString() == value) input.text.clear() }
            }
        }
        sendFile.setOnClickListener {
            pickerMode = selectedMode()
            openDocument.launch(arrayOf("*/*"))
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putString("pickerMode", pickerMode?.name)
        outState.putString("exportItemId", exportItemId)
        super.onSaveInstanceState(outState)
    }

    override fun onStop() {
        if (pickerMode == null && exportItemId == null) server.stop()
        super.onStop()
    }

    override fun onDestroy() {
        secret.removeCallbacks(expireQr)
        transfers.detach()
        super.onDestroy()
    }

    private fun restorePairing() {
        runCatching { pairing.restore() }.onSuccess { key ->
            key?.let {
                try {
                    secret.setText(UlabWire.hex(it))
                } finally {
                    it.fill(0)
                }
            }
        }.onFailure { message("Saved pairing secret is unavailable") }
    }

    private fun selectedMode() = Mode.entries[mode.selectedItemPosition]
    private fun Mode.label() = when (this) {
        Mode.PLAINTEXT -> "0 · Plaintext"
        Mode.AES256GCM -> "1 · AES-256-GCM"
        Mode.CHACHA20POLY1305 -> "2 · ChaCha20-Poly1305"
        Mode.HMACSHA256 -> "3 · HMAC-SHA256"
    }

    private fun ui(action: () -> Unit) {
        // Always dispatch asynchronously so a server callback cannot reenter its locks.
        window.decorView.post { if (!isDestroyed) action() }
    }

    private fun work(finished: () -> Unit = {}, action: () -> Unit) {
        transfers.workers.execute {
            try {
                action()
            } catch (e: Exception) {
                ui { message(e.message ?: "Operation failed") }
            } finally {
                ui(finished)
            }
        }
    }

    private fun updateSendButtons() {
        val enabled = !staging && qrStartedAt == null && !transfers.state.enrolling
        sendText.isEnabled = enabled
        sendFile.isEnabled = enabled
    }

    private fun stage(action: () -> Unit) {
        staging = true
        updateSendButtons()
        work(finished = { staging = false; updateSendButtons() }, action = action)
    }

    private fun message(text: String) { Toast.makeText(this, text, Toast.LENGTH_LONG).show() }

    private fun fileDetails(uri: Uri): Pair<String, Long?> {
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use {
            if (it.moveToFirst()) {
                val name = it.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val size = it.getColumnIndex(OpenableColumns.SIZE)
                return (if (name >= 0) it.getString(name) ?: "file" else "file") to
                    (if (size >= 0 && !it.isNull(size)) it.getLong(size).takeIf { n -> n >= 0 } else null)
            }
        }
        return "file" to null
    }

    private fun received(item: ReceivedItem) {
        val warning = if (item.mode == Mode.PLAINTEXT) "\nUnauthenticated content" else ""
        card("Received" + warning, item.mode, item.meta, item.text, item.id)
    }

    private fun card(title: String, protection: Mode, meta: ItemMeta, text: String?, itemId: String? = null) {
        val panel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(14.dp(), 12.dp(), 14.dp(), 12.dp())
            background = android.graphics.drawable.GradientDrawable().apply {
                setColor(0xFFFFFFFF.toInt())
                cornerRadius = 12.dp().toFloat()
                setStroke(1.dp(), 0xFFD7E0EB.toInt())
            }
        }
        panel.addView(TextView(this).apply {
            setTextColor(0xFF14243A.toInt())
            textSize = 16f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            this.text = "$title · " + protection.label()
        })
        panel.addView(TextView(this).apply {
            setTextColor(0xFF344C66.toInt())
            setTextIsSelectable(true)
            this.text = listOfNotNull(meta.name.ifEmpty { null }, meta.size.toString() + " bytes",
                text?.ifEmpty { "(empty message)" }).joinToString("\n")
        })
        if (itemId != null) {
            panel.addView(Button(this).apply {
                this.text = "Export"
                setOnClickListener {
                    exportItemId = itemId
                    createDocument.launch(meta.name.ifEmpty { "message.txt" })
                }
            })
        }
        val params = LinearLayout.LayoutParams(-1, -2).apply { topMargin = 8.dp() }
        history.addView(panel, 0, params)
        if (history.childCount > 60) history.removeViewAt(60)
    }

    private fun Int.dp() = (this * resources.displayMetrics.density + 0.5f).toInt()
}

internal class TransferModel(application: Application) : AndroidViewModel(application) {
    private data class Observer(
        val state: () -> Unit,
        val sent: (UlabServer.SentItem) -> Unit,
        val received: (ReceivedItem) -> Unit,
    )

    @Volatile private var observer: Observer? = null
    @Volatile var state = UlabServer.State(false, false, false, 0, "Server stopped")
        private set
    val workers = Executors.newSingleThreadExecutor()
    val server = UlabServer(
        File(application.filesDir, "transfers"),
        nanoTime = SystemClock::elapsedRealtimeNanos,
        onState = { state = it; observer?.state?.invoke() },
        onSent = { observer?.sent?.invoke(it) },
        onReceived = { observer?.received?.invoke(it) },
    )

    fun observe(onState: () -> Unit, onSent: (UlabServer.SentItem) -> Unit, onReceived: (ReceivedItem) -> Unit) {
        observer = Observer(onState, onSent, onReceived)
        onState()
    }

    fun detach() { observer = null }

    override fun onCleared() {
        server.close()
        workers.shutdownNow()
    }
}
