"""Unit and real-TCP integration tests for the Pi 5 passive ULAB translator, IPC sync, and security invariants."""
import asyncio
import hashlib
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
PI = ROOT / "apps" / "raspberrypi"
if str(PI) not in sys.path:
    sys.path.insert(0, str(PI))

import relay
import translator


def build_ulab_frame(frame_type: int, mode: int, seq: int, item_id: bytes, chunk_idx: int, body: bytes) -> bytes:
    control = frame_type == 1 or frame_type >= 5
    overhead = 32 if (control or mode == 3) else (0 if mode == 0 else 16)
    length = 72 + len(body) + overhead
    header = struct.pack(
        ">IBBBBQ16sQI",
        length,
        1,
        frame_type,
        mode,
        0,
        seq,
        item_id,
        chunk_idx,
        len(body),
    )
    return header + (b"\xaa" * 32) + body + (b"\xbb" * overhead)


def build_visible_text_transfer(mode: int, start_seq: int, item_id: bytes, text: str) -> bytes:
    raw = text.encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    open_body = json.dumps({"mode": mode}, separators=(",", ":")).encode("utf-8")
    meta_body = json.dumps(
        {
            "kind": "text",
            "name": "",
            "media_type": "text/plain; charset=utf-8",
            "size": len(raw),
            "chunk_size": 65536,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    frames = [
        build_ulab_frame(1, mode, start_seq, item_id, 0, open_body),
        build_ulab_frame(2, mode, start_seq + 1, item_id, 0, meta_body),
    ]
    seq = start_seq + 2
    chunks = 0
    for off in range(0, len(raw), 65536):
        part = raw[off : off + 65536]
        frames.append(build_ulab_frame(3, mode, seq, item_id, chunks, part))
        seq += 1
        chunks += 1
    end_body = json.dumps({"bytes": len(raw), "chunks": chunks, "sha256": digest}, separators=(",", ":")).encode("utf-8")
    frames.append(build_ulab_frame(4, mode, seq, item_id, chunks, end_body))
    return b"".join(frames)


def build_encrypted_transfer(mode: int, start_seq: int, item_id: bytes, cipher_len: int = 24) -> bytes:
    open_body = json.dumps({"mode": mode}, separators=(",", ":")).encode("utf-8")
    return b"".join(
        [
            build_ulab_frame(1, mode, start_seq, item_id, 0, open_body),
            build_ulab_frame(2, mode, start_seq + 1, item_id, 0, b"\xcc" * 48),
            build_ulab_frame(3, mode, start_seq + 2, item_id, 0, b"\xdd" * cipher_len),
            build_ulab_frame(4, mode, start_seq + 3, item_id, 1, b"\xee" * 40),
        ]
    )


class TranslatorUnitTests(unittest.TestCase):
    def test_default_provider_is_offline_and_makes_zero_network_requests(self):
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(("TRANSLAT", "OPENAI_", "DEEPL_", "GOOGLE_", "AUTO_LANG_", "ULAB_TRANSLAT"))
        }
        with mock.patch.dict(os.environ, clean_env, clear=True):
            with mock.patch("urllib.request.urlopen", side_effect=AssertionError("unexpected external HTTP call")) as net:
                hub = translator.TranslationHub()
                self.assertEqual(hub.service.config.provider, "offline")
                self.assertFalse(hub.service.config.to_public_dict()["external_transmission"])

                for idx, mode in enumerate(("PLAINTEXT", "HMACSHA256")):
                    created, rec = hub.submit_sync(
                        {"msg_id": f"zero-net-{idx}", "sender": "laptop", "text": "안녕하세요!"},
                        wire_mode=mode,
                        origin="passive_wire",
                    )
                    self.assertTrue(created)
                    self.assertEqual(rec["provider"], "offline")
                    self.assertIn("Hello", rec["translated_text"])

                # Unknown or legacy 'auto' provider names must fall back to 'offline' with 0 network calls
                for bogus in ("auto", "unknown_provider", "   "):
                    cfg = translator.TranslationConfig(provider=bogus)
                    self.assertEqual(cfg.provider, "offline")
                    res = translator.TranslatorService(cfg).translate_sync("Hello", sender="phone")
                    self.assertEqual(res.provider, "offline")
                    self.assertEqual(res.translated_text, "안녕하세요")

                self.assertEqual(net.call_count, 0)

    def test_language_detection_and_offline_bidirectional_translation_including_en_ja(self):
        self.assertEqual(translator.detect_language("안녕하세요! 연결되었습니다."), "ko")
        self.assertEqual(translator.detect_language("Hello! This is a test message."), "en")
        self.assertEqual(translator.detect_language("こんにちは！テストメッセージです。"), "ja")
        self.assertEqual(translator.detect_language("你好，测试消息"), "zh")

        svc = translator.TranslatorService(translator.TranslationConfig(provider="offline"))
        self.assertIn("Hello", svc.translate_sync("안녕하세요!", sender="laptop").translated_text)
        self.assertIn("안녕하세요", svc.translate_sync("Hello!", sender="phone").translated_text)
        self.assertIn("안녕하세요", svc.translate_sync("こんにちは！", sender="phone").translated_text)

        svc.update_rules({"auto_lang_rules": "en:ja,ko:en,default:ko"})
        r_en_ja = svc.translate_sync("Hello", sender="laptop")
        self.assertEqual(r_en_ja.target_lang, "ja")
        self.assertEqual(r_en_ja.translated_text, "こんにちは")

    def test_echo_loop_guard_blocks_all_reentry_vectors(self):
        hub = translator.TranslationHub(service=translator.TranslatorService(translator.TranslationConfig(provider="offline")))
        created, first = hub.submit_sync({"msg_id": "msg-100", "sender": "laptop", "text": "안녕하세요"})
        self.assertTrue(created)
        self.assertEqual(first["translated_text"], "Hello")

        created_dup, dup = hub.submit_sync({"msg_id": "msg-100", "sender": "laptop", "text": "안녕하세요"})
        self.assertFalse(created_dup)
        self.assertTrue(dup["duplicate_blocked"])

        with self.assertRaises(ValueError):
            hub.submit_sync(first)
        with self.assertRaises(ValueError):
            hub.submit_sync({"msg_id": "msg-101", "sender": "laptop", "text": "안녕"}, bound_role="phone")
        with self.assertRaises(ValueError):
            hub.submit_sync({"msg_id": "msg-102", "origin_msg_id": "msg-100", "sender": "phone", "text": "Hello"})

        snap = hub.snapshot()
        self.assertEqual(snap["stats"]["total_translated"], 1)
        self.assertGreaterEqual(snap["loop_guard"]["blocked_total"], 4)

    def test_concurrent_export_serializes_snapshots_without_losing_newer_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            tx_path = Path(tmp) / "private" / "translations.json"
            hub = translator.TranslationHub(
                service=translator.TranslatorService(translator.TranslationConfig(provider="offline")),
                export_path=tx_path,
            )
            first_entered = threading.Event()
            call_count = 0
            hook_lock = threading.Lock()

            def slow_first_write():
                nonlocal call_count
                with hook_lock:
                    call_count += 1
                    is_first = call_count == 1
                if is_first:
                    first_entered.set()
                    time.sleep(0.15)

            hub._export_write_hook = slow_first_write

            def worker_a():
                hub.submit_sync({"msg_id": "race-c2s", "sender": "laptop", "text": "안녕하세요"}, origin="passive_wire")

            def worker_b():
                first_entered.wait(timeout=2.0)
                hub.submit_sync({"msg_id": "race-s2c", "sender": "phone", "text": "Thank you"}, origin="passive_wire")

            ta = threading.Thread(target=worker_a)
            tb = threading.Thread(target=worker_b)
            ta.start()
            tb.start()
            ta.join(timeout=4.0)
            tb.join(timeout=4.0)

            saved = json.loads(tx_path.read_text(encoding="utf-8"))
            saved_ids = [item["msg_id"] for item in saved["items"]]
            self.assertEqual(set(saved_ids), {"race-c2s", "race-s2c"})
            if os.name == "posix":
                self.assertEqual(tx_path.stat().st_mode & 0o007, 0)

    def test_strict_protocol_validation_and_chunk_boundaries_vector_without_utf8_corruption(self):
        vectors_path = ROOT / "protocol" / "vectors" / "v1-positive.json"
        self.assertTrue(vectors_path.is_file(), "v1-positive.json missing")
        corpus = json.loads(vectors_path.read_text(encoding="utf-8"))
        hs = corpus["handshake_hex"]
        cb = next(s for s in corpus["scenarios"] if s["name"] == "chunk-boundaries")

        observed: list[dict] = []
        tap = translator.UlabStreamTap(observed.append)
        tap.feed("c2s", bytes.fromhex(hs["client_hello"]) + bytes.fromhex(hs["client_finish"]))
        tap.feed("s2c", bytes.fromhex(hs["server_hello"]))
        for rec in cb["records"]:
            raw = bytes.fromhex(rec["wire_hex"])
            # Feed across small unaligned slices to exercise TCP reassembly
            for off in range(0, len(raw), 509):
                tap.feed(rec["direction"], raw[off : off + 509])

        visible_texts = [o for o in observed if o["kind"] == "visible_text"]
        encrypted_items = [o for o in observed if o["kind"] == "encrypted"]
        self.assertEqual(len(encrypted_items), 2)
        self.assertEqual(len(visible_texts), 1)

        multi_chunk = visible_texts[0]
        self.assertEqual(multi_chunk["wire_mode"], "HMACSHA256")
        self.assertNotIn("\ufffd", multi_chunk["text"])
        self.assertEqual(len(multi_chunk["text"].encode("utf-8")), 65548)
        self.assertFalse(multi_chunk["truncated"])

        # Zero-byte visible text item (META.size=0, 0 DATA frames, END index=0) is also valid
        zero_obs: list[dict] = []
        zero_tap = translator.UlabStreamTap(zero_obs.append)
        ch = b"ULAB0001\x01" + (b"\x11" * 64)
        cf = b"ULAB0001\x03" + (b"\x33" * 32)
        zero_tap.feed("c2s", ch + cf + build_visible_text_transfer(0, 0, bytes.fromhex("10" * 16), ""))
        self.assertEqual(len(zero_obs), 1)
        self.assertEqual(zero_obs[0]["text"], "")
        self.assertEqual(zero_obs[0]["original_bytes"], 0)

        # Explicit preview byte limit preserves UTF-8 codepoint boundaries and marks truncated=True
        trunc_obs: list[dict] = []
        small_tap = translator.UlabStreamTap(trunc_obs.append, preview_max_bytes=20)
        small_tap.feed("c2s", ch + cf + build_visible_text_transfer(0, 0, bytes.fromhex("11" * 16), "안녕하세요 한글 경계 보존"))
        self.assertEqual(len(trunc_obs), 1)
        self.assertTrue(trunc_obs[0]["truncated"])
        self.assertNotIn("\ufffd", trunc_obs[0]["text"])
        self.assertLessEqual(len(trunc_obs[0]["text"].encode("utf-8")), 20)

        # Malformed END chunk_index or mismatched META.size must never emit an observation
        bad_obs: list[dict] = []
        bad_tap = translator.UlabStreamTap(bad_obs.append)
        item_id = bytes.fromhex("22" * 16)
        raw_txt = "위조된 크기".encode("utf-8")
        bad_end = json.dumps(
            {"bytes": len(raw_txt), "chunks": 1, "sha256": hashlib.sha256(raw_txt).hexdigest()},
            separators=(",", ":"),
        ).encode("utf-8")
        # END header chunk_index=0 disagrees with chunks=1
        bad_stream = (
            ch
            + cf
            + build_ulab_frame(1, 0, 0, item_id, 0, b'{"mode":0}')
            + build_ulab_frame(
                2,
                0,
                1,
                item_id,
                0,
                f'{{"kind":"text","name":"","media_type":"text/plain; charset=utf-8","size":{len(raw_txt)},"chunk_size":65536}}'.encode(),
            )
            + build_ulab_frame(3, 0, 2, item_id, 0, raw_txt)
            + build_ulab_frame(4, 0, 3, item_id, 0, bad_end)
        )
        bad_tap.feed("c2s", bad_stream)
        self.assertEqual(bad_obs, [])


class RelayAndDashboardSyncTests(unittest.IsolatedAsyncioTestCase):
    async def test_invalid_translator_env_never_stops_usb_byte_relay(self):
        bad_env = {
            "TRANSLATE_TIMEOUT_SEC": "invalid",
            "TRANSLATOR_PROVIDER": "not-a-provider",
            "ULAB_PREVIEW_MAX_BYTES": "bad-number",
            "AUTO_LANG_RULES": "broken_rule,ko:en",
        }
        upstreams = asyncio.Queue()
        up = await asyncio.start_server(lambda r, w: upstreams.put_nowait((r, w)), "127.0.0.1", 0)
        tmp = tempfile.TemporaryDirectory()
        try:
            with mock.patch.dict(os.environ, bad_env, clear=False):
                cfg = relay.Settings("lab", "127.0.0.1", "127.0.0.1", 43123, up.sockets[0].getsockname()[1])
                app = relay.Relay(cfg, Path(tmp.name) / "status.json", half_close_timeout=0.5)
                front = await asyncio.start_server(app.accept, "127.0.0.1", 0)
                try:
                    self.assertIsNotNone(app.translation_hub)
                    self.assertEqual(app.translation_hub.service.config.provider, "offline")
                    down_r, win_w = await asyncio.open_connection("127.0.0.1", front.sockets[0].getsockname()[1])
                    up_r, phone_w = await asyncio.wait_for(upstreams.get(), 2)
                    win_w.write(b"relay-continues")
                    await win_w.drain()
                    self.assertEqual(await asyncio.wait_for(up_r.readexactly(15), 2), b"relay-continues")
                    win_w.close()
                    phone_w.close()
                    await asyncio.gather(win_w.wait_closed(), phone_w.wait_closed(), return_exceptions=True)
                finally:
                    front.close()
                    await front.wait_closed()
                    await app.stop()
        finally:
            up.close()
            await up.wait_closed()
            tmp.cleanup()

    async def test_dashboard_rules_and_clear_apply_to_live_relay_and_survive_restart(self):
        import dashboard

        upstreams = asyncio.Queue()
        up = await asyncio.start_server(lambda r, w: upstreams.put_nowait((r, w)), "127.0.0.1", 0)
        tmp = tempfile.TemporaryDirectory()
        old_env = os.environ.get("ULAB_TRANSLATIONS_PATH")
        try:
            status_path = Path(tmp.name) / "status.json"
            tx_path = Path(tmp.name) / "private" / "translations.json"
            os.environ["ULAB_TRANSLATIONS_PATH"] = str(tx_path)

            cfg = relay.Settings("lab", "127.0.0.1", "127.0.0.1", 43123, up.sockets[0].getsockname()[1])
            app = relay.Relay(cfg, status_path, half_close_timeout=0.5, translations=tx_path)
            await app.start_control()
            front = await asyncio.start_server(app.accept, "127.0.0.1", 0)

            dashboard.TRANSLATION_HUB = translator.TranslationHub()
            httpd = ThreadingHTTPServer(("127.0.0.1", 0), dashboard.Page)
            base = f"http://127.0.0.1:{httpd.server_port}"
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()

            def api_get(path: str) -> dict:
                with urllib.request.urlopen(base + path, timeout=3) as r:
                    return json.loads(r.read().decode("utf-8"))

            def api_post(path: str, token: str, payload: dict) -> tuple[int, dict]:
                req = urllib.request.Request(
                    base + path,
                    data=json.dumps(payload).encode("utf-8"),
                    method="POST",
                    headers={"Content-Type": "application/json", "X-ULAB-Token": token, "Origin": base},
                )
                try:
                    with urllib.request.urlopen(req, timeout=3) as r:
                        return r.status, json.loads(r.read().decode("utf-8"))
                except urllib.error.HTTPError as err:
                    with err:
                        return err.code, json.loads(err.read().decode("utf-8"))

            try:
                st0 = await asyncio.to_thread(api_get, "/api/status")
                token = st0["token"]
                self.assertTrue(st0["translation"]["relay_synced"])
                self.assertEqual(st0["translation"]["config"]["provider"], "offline")

                # External provider without consent must be rejected
                code_no_consent, _ = await asyncio.to_thread(
                    api_post, "/api/translate/rules", token, {"provider": "google_free", "external_consent": False}
                )
                self.assertEqual(code_no_consent, 400)

                # Save 'en:ja' rule via dashboard HTTP and confirm relay applied it
                code_ok, rule_out = await asyncio.to_thread(
                    api_post,
                    "/api/translate/rules",
                    token,
                    {"provider": "offline", "auto_lang_rules": "en:ja,ko:en,default:ko"},
                )
                self.assertEqual(code_ok, 200)
                self.assertTrue(rule_out["value"]["relay_synced"])
                self.assertEqual(app.translation_hub.service.config.auto_lang_rules["en"], "ja")

                # Now run a real bidirectional ULAB TCP session through the relay
                down_r, win_w = await asyncio.open_connection("127.0.0.1", front.sockets[0].getsockname()[1])
                up_r, phone_w = await asyncio.wait_for(upstreams.get(), 2)

                ch = b"ULAB0001\x01" + (b"\x11" * 64)
                sh = b"ULAB0001\x02" + (b"\x22" * 64)
                cf = b"ULAB0001\x03" + (b"\x33" * 32)
                c2s_wire = ch + cf + build_visible_text_transfer(0, 0, bytes.fromhex("a1" * 16), "Hello")
                s2c_wire = sh + build_visible_text_transfer(3, 0, bytes.fromhex("b2" * 16), "Thank you")

                win_w.write(c2s_wire)
                phone_w.write(s2c_wire)
                await asyncio.gather(win_w.drain(), phone_w.drain())
                self.assertEqual(await asyncio.wait_for(up_r.readexactly(len(c2s_wire)), 3), c2s_wire)
                self.assertEqual(await asyncio.wait_for(down_r.readexactly(len(s2c_wire)), 3), s2c_wire)

                win_w.write_eof()
                phone_w.write_eof()
                await asyncio.wait_for(app.wait_idle(), 3)
                await asyncio.wait_for(app.wait_translations(), 3)

                # Both directions through Relay must have translated English -> Japanese ('en:ja')!
                st1 = await asyncio.to_thread(api_get, "/api/status")
                by_id = {item["msg_id"]: item for item in st1["translation"]["items"]}
                self.assertEqual(by_id["a1" * 16]["target_lang"], "ja")
                self.assertEqual(by_id["a1" * 16]["translated_text"], "こんにちは")
                self.assertEqual(by_id["a1" * 16]["content_authenticity"], "unauthenticated")
                self.assertEqual(by_id["a1" * 16]["origin"], "passive_wire")

                self.assertEqual(by_id["b2" * 16]["target_lang"], "ja")
                self.assertEqual(by_id["b2" * 16]["translated_text"], "ありがとうございます")

                if os.name == "posix":
                    self.assertEqual(tx_path.stat().st_mode & 0o007, 0)

                # Clear from dashboard -> must purge relay JSON, relay cache plaintext, and dashboard history
                code_clr, clr_out = await asyncio.to_thread(api_post, "/api/translate/clear", token, {})
                self.assertEqual(code_clr, 200)
                self.assertTrue(clr_out["value"]["relay_synced"])

                disk_raw = tx_path.read_text(encoding="utf-8")
                self.assertNotIn("Hello", disk_raw)
                self.assertNotIn("Thank you", disk_raw)
                self.assertNotIn("こんにちは", disk_raw)
                self.assertEqual(json.loads(disk_raw)["items"], [])

                # Simulate restarting dashboard with a brand-new TranslationHub
                dashboard.TRANSLATION_HUB = translator.TranslationHub()
                st_after_restart = await asyncio.to_thread(api_get, "/api/status")
                self.assertEqual(st_after_restart["translation"]["items"], [])

                # Deleted item IDs remain tombstoned in Relay so they cannot be re-ingested
                self.assertTrue(app.translation_hub.guard.has_seen("a1" * 16))
                _, cached_tomb = app.translation_hub.guard._completed["a1" * 16]
                self.assertIsNone(cached_tomb)

                win_w.close()
                phone_w.close()
                await asyncio.gather(win_w.wait_closed(), phone_w.wait_closed(), return_exceptions=True)
            finally:
                httpd.shutdown()
                httpd.server_close()
                front.close()
                await front.wait_closed()
                await app.stop()
        finally:
            if old_env is None:
                os.environ.pop("ULAB_TRANSLATIONS_PATH", None)
            else:
                os.environ["ULAB_TRANSLATIONS_PATH"] = old_env
            up.close()
            await up.wait_closed()
            tmp.cleanup()

    async def test_sse_queue_overflow_emits_resync_and_closes_stream(self):
        import dashboard

        dashboard.TRANSLATION_HUB = translator.TranslationHub(
            service=translator.TranslatorService(translator.TranslationConfig(provider="offline"))
        )
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), dashboard.Page)
        base = f"http://127.0.0.1:{httpd.server_port}"
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            def open_and_overflow() -> list[dict]:
                events: list[dict] = []
                with urllib.request.urlopen(base + "/api/translate/events", timeout=4) as resp:
                    first_line = resp.readline().decode("utf-8").strip()
                    if first_line.startswith("data: "):
                        events.append(json.loads(first_line[6:]))
                    _ = resp.readline()  # blank line
                    # Overflow the 64-item subscriber queue before reading again
                    for i in range(70):
                        dashboard.TRANSLATION_HUB.submit_sync(
                            {"msg_id": f"flood-{i}", "sender": "laptop", "text": "안녕하세요"}
                        )
                    while True:
                        line = resp.readline()
                        if not line:
                            break
                        txt = line.decode("utf-8").strip()
                        if txt.startswith("data: "):
                            events.append(json.loads(txt[6:]))
                return events

            received = await asyncio.to_thread(open_and_overflow)
            self.assertEqual(received[0]["event"], "ready")
            self.assertEqual(received[-1]["event"], "resync")
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
