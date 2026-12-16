# USBLinkLab for Android

Android runs ULAB v1 server S on IPv4 loopback port 43123. The Windows app remains client C. Android 9 (API 28) or newer is required.

## Build and install

Use JDK 17, Gradle 8.10.2 and Android SDK packages `platform-tools`, `platforms;android-35` and `build-tools;35.0.0`. Set `JAVA_HOME` and `ANDROID_HOME` and run from this directory.

~~~powershell
gradle testDebugUnitTest assembleDebug
adb devices -l
adb install -r .\app\build\outputs\apk\debug\app-debug.apk
~~~

Gradle needs an ASCII path on Windows. From the repository root, you can temporarily map an unused drive letter to the checkout and run the same build. The fixtures are read from the repository root.

~~~powershell
subst Z: (Get-Location).Path
if ($LASTEXITCODE -ne 0) { throw 'Choose an unused drive letter' }
try {
    gradle -p Z:\apps\android testDebugUnitTest assembleDebug
    if ($LASTEXITCODE -ne 0) { throw 'Android build failed' }
} finally {
    subst Z: /d
}
~~~

Open USBLinkLab. Choose **Scan QR** to read the Windows invitation, paste a canonical `ULABQR1:` payload, or enter a 64-digit hexadecimal secret. **Generate** creates a random key for a client that can import it. **Copy** copies a hexadecimal key to the clipboard. Android rejects the public protocol test key in both formats.

Choose **Start server**. A QR invitation expires 120 seconds after scanning or entry. The first complete `ULAB0001` prefix consumes the invitation and starts the 10-second handshake. An incomplete or unexpected prefix closes only that connection. If the invitation expires, you cancel it, or authentication fails, use the previous saved key or request a fresh invitation. A saved key can reconnect without the invitation deadline.

Android saves a new key with Android Keystore protection only after Windows authenticates. Wait for authentication before queuing transfers for a new invitation. This keeps unsent items from reaching a different peer after cancellation.

Outgoing protection is captured when you queue each text or choose a file. The queue holds up to 32 outstanding transfers. Received items are saved in app storage and can be exported from history. Mode 0 received cards are labeled **Unauthenticated content**. Keep the app open during a transfer. Stopping the server or leaving the app interrupts transfers in both directions. Unsent items stay queued while the app is open and resume on server restart or via **Resume queued transfers**. Retry an unconfirmed transfer by queueing it again.

## Raspberry Pi 5 and Windows

Connect the Pi’s USB gadget port to Windows and the Android device to a USB-A host port on the Pi. Keep an independent management connection to the Pi during setup. Start with the existing gadget and dashboard setup. [Pi relay setup](../../docs/relay-service.md) · [Windows relay settings](../windows/README.md#raspberry-pi-usb-relay-on-windows)

1. Install this revision’s relay code and systemd units on the Pi. Install ADB, enable USB debugging on the phone, and approve the Pi’s USB debugging authorization prompt. Install the APK with ADB from whichever host has the phone attached.
2. From the repository root on the Pi, run the following. Run ADB as the regular Pi user. With several connected devices, select the USB device explicitly with `adb -s SERIAL`.

   ~~~bash
   sudo bash apps/raspberrypi/install.sh
   sudo apt-get install adb
   sudo systemctl stop ulab-relay.service ulab-iproxy.service
   adb devices -l
   adb -d forward tcp:43124 tcp:43123
   adb forward --list
   sudo python3 /opt/ulab/configure.py --adb-owner-uid "$(id -u)" --enable
   systemctl is-active ulab-relay.service
   cat /run/ulab-relay/status.json
   ~~~

   Select the Pi gadget interface and address, and supply the Windows USB adapter’s IPv4 address when prompted. The ADB forward occupies Pi IPv4 loopback port 43124. The relay still listens on the configured gadget IPv4 address and port 43123. Recreate the forward after a Pi restart, ADB server restart, or USB reconnect if it no longer appears in the forward list.

   With multiple USB phones, replace `-d` with `-s SERIAL` for the chosen device. Verify the serial in both lists before configuring the relay. The Pi checks that the ADB server on loopback port 5037 and the forward belong to the specified UID. It requires one mapping to the phone's TCP port 43123 and an online USB device. If `adb devices -l` omits the `usb:` path, ADB must identify the same phone as its only USB device.

   The configuration stores a SHA-256 digest of the selected serial. The relay checks the device before and immediately after opening each connection. If it cannot confirm the same phone, it closes the session before forwarding data. Run the configuration command again when upgrading an older UID-only Android configuration or changing phones.

3. In Windows USBLinkLab, choose **Raspberry Pi USB relay**, enter the Pi **gadget IPv4 address** and port **43123**, apply it, and select the discovered adapter. For first pairing, clear **Use the saved direct iPhone pairing**. Choose **Pair** and leave the Windows QR dialog open. On Android, choose **Scan QR**, scan the Windows invite, and tap **Start server**. Then start pairing in the Windows dialog. Future connections use the saved relay pairing. Some Windows and dashboard labels still say iPhone.
4. Send text in both directions and check **Complete** in the sender’s history. If you also install the [Pi translation dashboard](https://github.com/leekmny/usb-link-lab/pull/4), use Plaintext or HMAC-SHA256 to make text visible to the Pi’s passive tap. The dashboard displays an encrypted observation for AES-256-GCM or ChaCha20-Poly1305. If the dashboard is installed as a user service, open it at `http://127.0.0.1:8765` on the Pi. [Relay runtime checks](../../docs/relay-service.md#runtime-checks)

To switch the Pi back to iPhone, stop the relay, remove the ADB forward with `adb forward --remove tcp:43124`, reconnect the iPhone, and run `sudo python3 /opt/ulab/configure.py --enable`. Add `--pair` if Apple host trust still needs to be established.
