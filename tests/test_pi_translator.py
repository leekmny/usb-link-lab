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
import urllib.parse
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


class ReviewRoundTwoTests(unittest.TestCase):
    """Regression tests for the second PR #4 review (commit 9f5d847)."""

    def _service(self, provider: str, allow_fb: bool = True) -> "translator.TranslatorService":
        return translator.TranslatorService(
            translator.TranslationConfig(provider=provider, allow_offline_fallback=allow_fb)
        )

    def test_google_free_timeout_never_sends_text_to_mymemory(self):
        for allow_fb in (True, False):
            svc = self._service("google_free", allow_fb)
            urls: list[str] = []

            def fake_http(url, **_kw):
                urls.append(url)
                raise TimeoutError("simulated google timeout")

            with mock.patch.object(svc, "_http_json", side_effect=fake_http):
                res = svc.translate_sync("Hello", sender="phone")
            self.assertEqual(len(urls), 1, urls)
            self.assertIn("translate.googleapis.com", urls[0])
            self.assertFalse(any("mymemory" in u for u in urls))
            if allow_fb:
                self.assertEqual(res.provider, "offline")  # local dictionary, no network
                self.assertEqual(res.status, "ok")
            else:
                self.assertEqual(res.status, "error")
                self.assertEqual(res.translated_text, "Hello")

    def test_input_cap_marks_partial_translation(self):
        text = "a" * 5400
        for provider, cap in (("google_free", 4000), ("mymemory", 500)):
            svc = self._service(provider)
            sent: list[str] = []

            def fake_http(url, **_kw):
                q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["q"][0]
                sent.append(q)
                if "mymemory" in url:
                    return {"responseStatus": 200, "responseData": {"translatedText": "번역"}}
                return [[["번역", q, None, None]]]

            hub = translator.TranslationHub(service=svc)
            with mock.patch.object(svc, "_http_json", side_effect=fake_http):
                _, rec = hub.submit_sync({"msg_id": f"cap-{provider}", "sender": "laptop", "text": text})
            self.assertEqual(len(sent[0].encode("utf-8")), cap)
            self.assertEqual(rec["provider"], provider)
            self.assertTrue(rec["translation_partial"])
            self.assertEqual(rec["translated_input_bytes"], cap)

        # Short text is not partial
        svc = self._service("google_free")
        with mock.patch.object(svc, "_http_json", return_value=[[["안녕", "hi", None, None]]]):
            res = svc.translate_sync("hi", sender="laptop")
        self.assertFalse(res.partial)

    def test_mymemory_sends_a_complete_utf8_prefix_with_fallback_disabled(self):
        svc = self._service("mymemory", allow_fb=False)
        for text, prefix, partial_bytes in (
            ("a" * 499, "a" * 499, None),
            ("a" * 497 + "한", "a" * 497 + "한", None),
            ("a" * 501, "a" * 500, 500),
            ("a" * 499 + "한", "a" * 499, 499),
            ("한" * 200, "한" * 166, 498),
        ):
            with self.subTest(size=len(text.encode("utf-8")), partial_bytes=partial_bytes):
                sent = []

                def limited_http(url, **kwargs):
                    q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query, errors="strict")["q"][0]
                    sent.append(q)
                    if len(q.encode("utf-8")) > 500:
                        return {"responseStatus": 403}
                    return {"responseStatus": 200, "responseData": {"translatedText": "번역"}}

                with mock.patch.object(svc, "_http_json", side_effect=limited_http):
                    result = svc.translate_sync(text, source_lang="en", target_lang="ko")
                self.assertEqual(result.status, "ok")
                self.assertEqual(sent, [prefix])
                self.assertEqual(result.partial, partial_bytes is not None)
                self.assertEqual(result.translated_input_bytes, partial_bytes)

    def test_relay_config_replaces_removed_rules_but_rule_patches_still_merge(self):
        relay_svc = self._service("offline")
        dash = self._service("offline")
        dash.apply_config_snapshot(relay_svc.update_rules({"auto_lang_rules": "es:ja"}))
        self.assertEqual(dash.resolve_languages("Hola", "phone", "es")[1], "ja")
        dash.apply_config_snapshot(relay_svc.update_rules({"auto_lang_rules": "en:ja"}))
        self.assertEqual(relay_svc.resolve_languages("Hola", "phone", "es")[1], "ko")
        self.assertEqual(dash.resolve_languages("Hola", "phone", "es")[1], "ko")
        self.assertEqual(dash.config.auto_lang_rules, relay_svc.config.auto_lang_rules)
        dash.update_rules({"auto_lang_rules": {"es": "fr"}})
        self.assertEqual(dash.resolve_languages("Hello", "phone", "en")[1], "ja")
        dash.apply_config_snapshot({"auto_lang_rules": {}})
        self.assertEqual(dash.config.auto_lang_rules, {})

    def test_delayed_clear_reply_preserves_already_ingested_messages(self):
        with tempfile.TemporaryDirectory() as tmp:
            tx_path = Path(tmp) / "private" / "translations.json"
            hub = translator.TranslationHub(service=self._service("offline"), export_path=tx_path)
            dash = translator.TranslationHub(service=self._service("offline"))
            hub.submit_sync({"msg_id": "old-1", "sender": "phone", "text": "before"})
            self.assertEqual(dash.ingest_relay_file(tx_path), 1)
            for n in (1, 2):
                rev = hub.clear_history()
                hub.submit_sync({"msg_id": f"new-{n}", "sender": "phone", "text": "after"})
                self.assertEqual(dash.ingest_relay_file(tx_path), 1)
                generation = dash.clear_generation()
                self.assertEqual(dash.clear_history(rev, hub.instance_id), generation)
                self.assertEqual(dash.ingest_relay_file(tx_path), 0)
                self.assertEqual(dash.snapshot()["items"], hub.snapshot()["items"])
            # An even older acknowledgement must also be inert.
            self.assertEqual(dash.clear_history(1, hub.instance_id), generation)
            self.assertEqual([item["msg_id"] for item in dash.snapshot()["items"]], ["new-2"])

    def test_first_snapshot_after_clear_removes_prior_history_once_per_instance(self):
        with tempfile.TemporaryDirectory() as tmp:
            tx_path = Path(tmp) / "private" / "translations.json"
            dash = translator.TranslationHub(service=self._service("offline"))
            dash.submit_sync({"msg_id": "local-1", "sender": "laptop", "text": "before"})
            for n in (1, 2):
                hub = translator.TranslationHub(service=self._service("offline"), export_path=tx_path)
                rev = hub.clear_history()
                hub.submit_sync({"msg_id": f"new-{n}", "sender": "phone", "text": "after"})
                self.assertEqual(dash.ingest_relay_file(tx_path), 1)
                self.assertEqual(dash.snapshot()["items"], hub.snapshot()["items"])
                self.assertEqual(dash.clear_history(rev, hub.instance_id), n)
                self.assertEqual(dash.snapshot()["items"], hub.snapshot()["items"])

    def test_clear_during_inflight_translation_does_not_restore_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            tx_path = Path(tmp) / "private" / "translations.json"
            svc = self._service("offline")
            hub = translator.TranslationHub(service=svc, export_path=tx_path)
            entered, release = threading.Event(), threading.Event()

            def slow_hook(text, src, dst):
                entered.set()
                release.wait(3)
                return "번역된 비밀"

            svc.custom_hook = slow_hook
            errors: list[Exception] = []

            def worker():
                try:
                    hub.submit_sync({"msg_id": "inflight-1", "sender": "laptop", "text": "삭제될 원문"},
                                    origin="passive_wire")
                except ValueError as exc:
                    errors.append(exc)

            t = threading.Thread(target=worker)
            t.start()
            self.assertTrue(entered.wait(2))
            hub.clear_history()
            release.set()
            t.join(3)

            disk = tx_path.read_text(encoding="utf-8")
            self.assertEqual(json.loads(disk)["items"], [])
            self.assertNotIn("삭제될 원문", disk)
            self.assertEqual(hub.snapshot()["items"], [])
            self.assertTrue(errors and "discarded_after_clear" in str(errors[0]))
            self.assertIsNone(hub.guard._completed["inflight-1"][1])  # plaintext-free tombstone

            # Encrypted observation stamped before a clear is also discarded
            gen = hub.clear_generation()
            hub.clear_history()
            self.assertIsNone(hub.record_encrypted_wire_item(
                msg_id="enc-old", sender="phone", wire_mode="AES256GCM", data_bytes=8, clear_generation=gen))
            self.assertEqual(json.loads(tx_path.read_text(encoding="utf-8"))["items"], [])

    def test_delayed_dashboard_file_read_does_not_restore_cleared_items(self):
        with tempfile.TemporaryDirectory() as tmp:
            tx_path = Path(tmp) / "private" / "translations.json"
            relay_hub = translator.TranslationHub(service=self._service("offline"), export_path=tx_path)
            relay_hub.submit_sync({"msg_id": "old-1", "sender": "laptop", "text": "지워야 할 원문"})
            stale_file = tx_path.read_text(encoding="utf-8")

            dash = translator.TranslationHub(service=self._service("offline"))

            def clear_while_reading():
                # Dashboard 'clear' arrives after the file was read but before it is applied.
                rev = relay_hub.clear_history()
                dash.clear_history(rev, relay_hub.instance_id)

            dash._ingest_read_hook = clear_while_reading
            self.assertEqual(dash.ingest_relay_file(tx_path), 0)
            dash._ingest_read_hook = None
            self.assertEqual(dash.snapshot()["items"], [])

            # An older revision written back (stale reader / late replace) is rejected outright.
            tx_path.write_text(stale_file, encoding="utf-8")
            self.assertEqual(dash.ingest_relay_file(tx_path), 0)
            self.assertEqual(dash.snapshot()["items"], [])

            # A relay restart (new instance, revision restarts at 0) is still accepted.
            fresh_relay = translator.TranslationHub(service=self._service("offline"), export_path=tx_path)
            fresh_relay.submit_sync({"msg_id": "new-1", "sender": "phone", "text": "Hello"})
            self.assertEqual(dash.ingest_relay_file(tx_path), 1)
            self.assertEqual([i["msg_id"] for i in dash.snapshot()["items"]], ["new-1"])

    def test_clear_scrubs_cache_when_translation_has_already_appended(self):
        hub = translator.TranslationHub(service=self._service("offline"))
        appended, resume = threading.Event(), threading.Event()
        append = hub._append_and_export

        def pause_after_append(*args, **kwargs):
            result = append(*args, **kwargs)
            appended.set()
            resume.wait(3)
            return result

        with mock.patch.object(hub, "_append_and_export", side_effect=pause_after_append):
            worker = threading.Thread(target=hub.submit_sync, args=(
                {"msg_id": "cache-race", "sender": "laptop", "text": "secret"},))
            worker.start()
            try:
                self.assertTrue(appended.wait(2))
                hub.clear_history()
            finally:
                resume.set()
                worker.join(3)
        self.assertEqual(hub.snapshot()["items"], [])
        self.assertIsNone(hub.guard._completed["cache-race"][1])

    def test_peer_uid_lookup_parses_proc_net_tcp(self):
        import dashboard

        client = dashboard._proc_tcp_addr("127.0.0.1", 50000)
        server = dashboard._proc_tcp_addr("127.0.0.1", 8765)
        self.assertEqual(client, "0100007F:C350")
        table = (
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            f"   0: {server} {client} 01 00000000:00000000 00:00000000 00000000  1000        0 1 1\n"
            f"   1: {client} {server} 06 00000000:00000000 00:00000000 00000000     0        0 0 1\n"
            f"   2: {client} {server} 01 00000000:00000000 00:00000000 00000000  1001        0 2 1\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp) / "tcp"
            proc.write_text(table)
            self.assertEqual(dashboard.lookup_peer_uid("127.0.0.1", 50000, 8765, proc), 1001)
            self.assertIsNone(dashboard.lookup_peer_uid("127.0.0.1", 50001, 8765, proc))


class ReviewRoundTwoAsyncTests(unittest.IsolatedAsyncioTestCase):
    async def test_relay_clear_does_not_acknowledge_failed_disk_replacement(self):
        with tempfile.TemporaryDirectory() as tmp:
            tx_path = Path(tmp) / "private" / "translations.json"
            hub = translator.TranslationHub(export_path=tx_path)
            server = translator.RelayControlServer(hub, tx_path.parent)
            await server.start()
            try:
                hub.submit_sync({"msg_id": "before-clear", "sender": "laptop", "text": "secret"})
                with mock.patch.object(translator.os, "replace", side_effect=PermissionError("denied")):
                    with self.assertRaisesRegex(ValueError, "denied"):
                        await asyncio.to_thread(
                            translator.relay_control_request, tx_path, {"action": "clear"})
                self.assertEqual(list(tx_path.parent.glob(".translations.json.*.tmp")), [])
                self.assertEqual(hub.snapshot()["items"], [])
            finally:
                await server.stop()

    async def test_control_server_start_is_serialized_and_stop_leaves_no_listener(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "private"
            cfg = relay.Settings("lab", "127.0.0.1", "127.0.0.1", 43123, 43124)
            app = relay.Relay(cfg, Path(tmp) / "status.json", translations=base / "translations.json")
            # Constructing inside a running loop must not start a listener by itself.
            await asyncio.sleep(0)
            self.assertFalse(app.control_server.is_listening)
            await asyncio.gather(app.start_control(), app.start_control(), app.control_server.start())
            self.assertEqual(app.control_server.listeners_opened, 1)
            await app.stop()
            self.assertFalse(app.control_server.is_listening)
            self.assertFalse((base / "control.sock").exists())
            self.assertFalse((base / "control.json").exists())

    async def test_control_status_has_no_history_and_survives_1mib_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            tx_path = Path(tmp) / "private" / "translations.json"
            hub = translator.TranslationHub(
                service=translator.TranslatorService(translator.TranslationConfig(provider="offline")),
                export_path=tx_path,
            )
            server = translator.RelayControlServer(hub, tx_path.parent)
            await server.start()
            try:
                big = "x" * translator.MAX_TEXT_SIZE
                await asyncio.to_thread(hub.submit_sync, {"msg_id": "big-1", "sender": "laptop", "text": big},
                                        origin="passive_wire")
                st = await asyncio.to_thread(translator.relay_control_request, tx_path, {"action": "status"})
                self.assertIsInstance(st, dict)
                self.assertNotIn("items", st)
                self.assertEqual(st["stats"]["history_count"], 1)
                self.assertEqual(st["instance_id"], hub.instance_id)
                self.assertIn("provider", st["config"])
            finally:
                await server.stop()


class DashboardAccessAndFailureTests(unittest.TestCase):
    def setUp(self):
        import dashboard

        self.dashboard = dashboard
        self.tmp = tempfile.TemporaryDirectory()
        self.tx_path = Path(self.tmp.name) / "private" / "translations.json"
        self.env = mock.patch.dict(os.environ, {"ULAB_TRANSLATIONS_PATH": str(self.tx_path)})
        self.env.start()
        dashboard.TRANSLATION_HUB = translator.TranslationHub(
            service=translator.TranslatorService(translator.TranslationConfig(provider="offline"))
        )
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), dashboard.Page)
        self.base = f"http://127.0.0.1:{self.httpd.server_port}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.env.stop()
        self.tmp.cleanup()

    def _get(self, path):
        try:
            with urllib.request.urlopen(self.base + path, timeout=4) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as err:
            with err:
                return err.code, err.read()

    def _post(self, path, token, payload):
        req = urllib.request.Request(
            self.base + path, data=json.dumps(payload).encode("utf-8"), method="POST",
            headers={"Content-Type": "application/json", "X-ULAB-Token": token, "Origin": self.base},
        )
        try:
            with urllib.request.urlopen(req, timeout=4) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            with err:
                body = err.read().decode("utf-8")
                return err.code, (json.loads(body) if body.startswith("{") else {})

    def test_other_local_account_gets_no_status_token_sse_or_api(self):
        d = self.dashboard
        with mock.patch.object(d, "ENFORCE_PEER_UID", True), mock.patch.object(d, "OPERATOR_UID", 1000):
            with mock.patch.object(d, "PEER_UID_LOOKUP", return_value=1001):
                for path in ("/api/status", "/api/translate/events", "/"):
                    self.assertEqual(self._get(path)[0], 403, path)
                self.assertEqual(self._post("/api/translate/clear", d.TOKEN, {})[0], 403)
            with mock.patch.object(d, "PEER_UID_LOOKUP", return_value=None):
                self.assertEqual(self._get("/api/status")[0], 403)  # fail closed
            with mock.patch.object(d, "PEER_UID_LOOKUP", return_value=1000):
                code, body = self._get("/api/status")
                self.assertEqual(code, 200)
                self.assertEqual(json.loads(body)["token"], d.TOKEN)

    def test_rules_and_clear_report_failure_when_relay_did_not_apply(self):
        d = self.dashboard
        code, body = self._get("/api/status")
        status = json.loads(body)
        self.assertFalse(status["translation"]["relay_synced"])
        token = status["token"]

        code, out = self._post("/api/translate/rules", token, {"auto_lang_rules": "en:ja"})
        self.assertEqual(code, 503)
        self.assertFalse(out["ok"])
        self.assertFalse(out["relay_synced"])
        self.assertEqual(d.TRANSLATION_HUB.service.config.auto_lang_rules["en"], "ko")  # unchanged

        self.tx_path.parent.mkdir(parents=True, exist_ok=True)
        self.tx_path.write_text('{"items":[{"msg_id":"x","text":"남은 원문"}]}', encoding="utf-8")
        with mock.patch.object(Path, "unlink", side_effect=PermissionError("denied")):
            code, out = self._post("/api/translate/clear", token, {})
        self.assertEqual(code, 503)
        self.assertFalse(out["ok"])
        self.assertTrue(out["value"]["relay_file_left"])
        self.assertIn("다시 표시될 수 있습니다", out["error"])

    def test_test_input_checks_the_applied_provider_before_sending(self):
        d = self.dashboard
        payload = {"msg_id": "stale-form", "sender": "laptop", "text": "Hello",
                   "expected_provider": "offline"}
        cfg = translator.TranslationConfig(provider="google_free").to_public_dict()
        with mock.patch.object(translator, "relay_control_request", return_value={"config": cfg}):
            with mock.patch.object(d.TRANSLATION_HUB.service, "_http_json") as network:
                code, _ = self._post("/api/translate", d.TOKEN, payload)
                self.assertEqual(code, 409)
                network.assert_not_called()


if __name__ == "__main__":
    unittest.main()
