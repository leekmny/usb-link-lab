import importlib.util
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

PI = Path(__file__).resolve().parents[1] / "apps" / "raspberrypi"
sys.path.insert(0, str(PI))


class ProvisionTests(unittest.TestCase):
    def test_dynamic_unit_uid_requires_private_systemd_runtime_directory(self):
        from gadget import directory_uid
        from types import SimpleNamespace
        self.assertEqual(directory_uid(SimpleNamespace(st_mode=0o40555, st_uid=62962)), 62962)
        for mode, uid in ((0o120777, 62962), (0o40777, 62962), (0o40555, 0), (0o100644, 62962)):
            self.assertIsNone(directory_uid(SimpleNamespace(st_mode=mode, st_uid=uid)))

    def test_only_usb_device_never_picks_first_from_multiple(self):
        self.assertIsNotNone(importlib.util.find_spec("configure"), "provisioning is missing")
        from configure import select_device
        a = "A" * 40
        b = "00008030-" + "B" * 16
        self.assertEqual(select_device([b], True), b)
        for devices in ([], [a, b], ["--network"], [" " + a]):
            with self.subTest(devices=devices), self.assertRaises(ValueError):
                select_device(devices, True)

    def test_upstream_options_require_local_source_and_explicit_device(self):
        self.assertIsNotNone(importlib.util.find_spec("usb_proxy"), "USB launcher is missing")
        from usb_proxy import iproxy_argv
        udid = "00008030-" + "B" * 16
        usage = "--local --udid --source LOCAL_PORT:DEVICE_PORT"
        self.assertEqual(iproxy_argv(usage, udid, 53000),
                         ["/usr/bin/iproxy", "-l", "-u", udid, "-s", "127.0.0.1", "53000:43123"])
        for missing in usage.split():
            with self.subTest(missing=missing), self.assertRaises(ValueError):
                iproxy_argv(usage.replace(missing, ""), udid, 53000)
        with self.assertRaises(ValueError):
            iproxy_argv(usage, " -n", 53000)

    def test_configuration_writes_selected_phone_to_private_file_only(self):
        self.assertIsNotNone(importlib.util.find_spec("configure"), "provisioning is missing")
        from configure import write_config
        from relay import Settings
        udid = "C" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = Settings("demo0", "192.0.2.1", "192.0.2.2", 43123, 46124)
            write_config(root, config, udid)
            self.assertEqual((root / "iphone.udid").read_text().strip(), udid)
            raw = (root / "relay.json").read_text()
            self.assertNotIn(udid, raw)
            self.assertEqual(json.loads(raw)["upstream_port"], 46124)
            if os.name == "posix":
                self.assertEqual((root / "iphone.udid").stat().st_mode & 0o777, 0o600)

    def test_malformed_config_is_rejected_with_no_value_in_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "sample.json"
            config.write_text('{"private_unexpected_key": "synthetic-secret"}')
            app = PI / "relay.py"
            self.assertTrue(app.exists(), "relay is missing")
            run = subprocess.run([sys.executable, str(app), "--config", str(config)],
                                 capture_output=True, text=True, timeout=4)
            self.assertEqual(run.returncode, 1)
            self.assertNotIn("synthetic-secret", run.stdout + run.stderr)
            self.assertNotIn("private_unexpected_key", run.stdout + run.stderr)
            self.assertEqual(json.loads(run.stdout)["event"], "unavailable")

    def test_android_upstream_preserves_saved_iphone_and_checks_owner(self):
        from configure import write_config
        from relay import Settings
        from usb_proxy import main as proxy_main
        from unittest.mock import patch
        import gadget

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ios = Settings("demo0", "192.0.2.1", "192.0.2.2", 43123, 43124)
            udid = "C" * 40
            write_config(root, ios, udid)
            android = Settings.parse(dict(json.loads((root / "relay.json").read_text()), adb_owner_uid=1000,
                                          adb_serial_sha256=hashlib.sha256(b"LAB-A").hexdigest()))
            write_config(root, android, None)
            self.assertEqual(Settings.load(root / "relay.json"), android)
            self.assertEqual((root / "iphone.udid").read_text().strip(), udid)
            with patch.object(Settings, "load", return_value=android):
                self.assertEqual(proxy_main(check_config=True), 1)
            self.assertNotIn("LAB-A", (root / "relay.json").read_text())
            with patch.object(gadget, "loopback_owned_by", return_value=True) as check, \
                    patch.object(gadget, "adb_query", side_effect=["LAB-A tcp:43124 tcp:43123\n",
                                                                  "LAB-A device usb:1-1 transport_id:3\n"]):
                self.assertTrue(gadget.upstream_available(android))
                check.assert_any_call(43124, 1000)
                check.assert_any_call(5037, 1000)
            with self.assertRaises(ValueError):
                Settings.parse(dict(json.loads((root / "relay.json").read_text()), adb_owner_uid=0))
            write_config(root, ios, udid)
            self.assertEqual(Settings.load(root / "relay.json"), ios)
            with patch.object(Settings, "load", return_value=ios):
                self.assertEqual(proxy_main(check_config=True), 0)

    def test_android_forward_is_bound_to_one_online_usb_phone(self):
        from unittest.mock import patch
        import gadget
        from relay import Settings

        values = dict(interface="demo0", listen_address="192.0.2.1", windows_address="192.0.2.2",
                      listen_port=43123, upstream_port=43124, adb_owner_uid=1000)
        with self.assertRaises(ValueError):
            Settings.parse(values)  # Old owner-only configurations need to be provisioned again.
        forward = "LAB-A tcp:43124 tcp:43123\n"
        usb = "LAB-A device usb:2-1 product:sample transport_id:7\n"
        with patch.object(gadget, "loopback_owned_by", return_value=True), \
                patch.object(gadget, "adb_query", side_effect=[forward, usb]):
            pin = gadget.adb_usb_target(43124, 1000)
        self.assertEqual(pin, hashlib.sha256(b"LAB-A").hexdigest())
        config = Settings.parse(dict(values, adb_serial_sha256=pin))
        for mapping, devices in (
            ("", usb), (forward, ""), (forward, usb.replace("device", "offline")),
            (forward.replace("43123", "43210"), usb), (forward.replace("43124", "43210"), usb),
            (forward.replace("LAB-A", "LAB-B"), usb.replace("LAB-A", "LAB-B")),
            (forward, usb + usb), (forward + forward, usb),
        ):
            with self.subTest(mapping=mapping, devices=devices), \
                    patch.object(gadget, "loopback_owned_by", return_value=True), \
                    patch.object(gadget, "adb_query", side_effect=[mapping, devices]):
                self.assertFalse(gadget.upstream_available(config))
        for serial, allowed in (("LAB-A", True), ("LAB-B", False), (ValueError("no unique USB device"), False)):
            with self.subTest(serial=serial), patch.object(gadget, "loopback_owned_by", return_value=True), \
                    patch.object(gadget, "adb_query", side_effect=[
                        forward, usb.replace("usb:2-1", "model:phone"), serial]) as query:
                self.assertEqual(gadget.upstream_available(config), allowed)
                query.assert_called_with("host-usb:get-serialno")
        with patch.object(gadget, "loopback_owned_by", return_value=True), \
                patch.object(gadget, "adb_query", side_effect=TimeoutError):
            self.assertFalse(gadget.upstream_available(config))
        for wrong_port in (5037, 43124):
            with patch.object(gadget, "loopback_owned_by", side_effect=lambda p, uid: p != wrong_port), \
                    patch.object(gadget, "adb_query", side_effect=AssertionError):
                self.assertFalse(gadget.upstream_available(config))

    def test_adb_inventory_protocol_rejects_errors_and_truncated_frames(self):
        import socket
        from unittest.mock import patch
        import gadget

        for reply in (b"OKAY0003A\tB", b"OKAY0000", b"FAIL0003bad", b"OKAY0004abc", b"OKAY00-X"):
            client, server = socket.socketpair()
            with self.subTest(reply=reply), client, server:
                server.sendall(reply)
                server.shutdown(socket.SHUT_WR)
                with patch.object(socket, "create_connection", return_value=client):
                    if reply in (b"OKAY0003A\tB", b"OKAY0000"):
                        self.assertEqual(gadget.adb_query("host:devices-l"), reply[8:].decode())
                    else:
                        with self.assertRaises(ValueError):
                            gadget.adb_query("host:devices-l")
                self.assertEqual(server.recv(128), b"000ehost:devices-l")
