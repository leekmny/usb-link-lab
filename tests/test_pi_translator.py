"""Unit and real-TCP integration tests for the Pi 5 real-time bidirectional translator and ULAB tap."""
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
import unittest
import urllib.request

PI = Path(__file__).resolve().parents[1] / "apps" / "raspberrypi"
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
    header_hmac = b"\xaa" * 32
    trailer = b"\xbb" * overhead
    return header + header_hmac + body + trailer


def build_visible_text_transfer(mode: int, start_seq: int, item_id: bytes, text: str) -> bytes:
    raw = text.encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    open_body = json.dumps({"mode": mode}).encode("utf-8")
    meta_body = json.dumps(
        {
            "kind": "text",
            "name": "",
            "media_type": "text/plain; charset=utf-8",
            "size": len(raw),
            "chunk_size": 65536,
        }
    ).encode("utf-8")
    end_body = json.dumps({"bytes": len(raw), "chunks": 1, "sha256": digest}).encode("utf-8")
    return b"".join(
        [
            build_ulab_frame(1, mode, start_seq, item_id, 0, open_body),
            build_ulab_frame(2, mode, start_seq + 1, item_id, 0, meta_body),
            build_ulab_frame(3, mode, start_seq + 2, item_id, 0, raw),
            build_ulab_frame(4, mode, start_seq + 3, item_id, 0, end_body),
        ]
    )


def build_encrypted_transfer(mode: int, start_seq: int, item_id: bytes, cipher_len: int = 24) -> bytes:
    open_body = json.dumps({"mode": mode}).encode("utf-8")
    return b"".join(
        [
            build_ulab_frame(1, mode, start_seq, item_id, 0, open_body),
            build_ulab_frame(2, mode, start_seq + 1, item_id, 0, b"\xcc" * 48),
            build_ulab_frame(3, mode, start_seq + 2, item_id, 0, b"\xdd" * cipher_len),
            build_ulab_frame(4, mode, start_seq + 3, item_id, 0, b"\xee" * 40),
        ]
    )


class TranslatorUnitTests(unittest.TestCase):
    def test_language_detection_and_offline_bidirectional_translation(self):
        self.assertEqual(translator.detect_language("안녕하세요! 연결되었습니다."), "ko")
        self.assertEqual(translator.detect_language("Hello! This is a test message."), "en")
        self.assertEqual(translator.detect_language("こんにちは！テストメッセージです。"), "ja")
        self.assertEqual(translator.detect_language("你好，测试消息"), "zh")

        cfg = translator.TranslationConfig(provider="offline")
        svc = translator.TranslatorService(cfg)

        r_ko = svc.translate_sync("안녕하세요!", sender="laptop", source_lang="auto", target_lang="auto")
        self.assertEqual(r_ko.source_lang, "ko")
        self.assertEqual(r_ko.target_lang, "en")
        self.assertIn("Hello", r_ko.translated_text)

        r_en = svc.translate_sync("Hello!", sender="phone", source_lang="auto", target_lang="auto")
        self.assertEqual(r_en.source_lang, "en")
        self.assertEqual(r_en.target_lang, "ko")
        self.assertIn("안녕하세요", r_en.translated_text)

        r_ja = svc.translate_sync("こんにちは！", sender="phone", source_lang="auto", target_lang="auto")
        self.assertEqual(r_ja.source_lang, "ja")
        self.assertEqual(r_ja.target_lang, "ko")
        self.assertIn("안녕하세요", r_ja.translated_text)

    def test_echo_loop_guard_blocks_all_reentry_vectors(self):
        cfg = translator.TranslationConfig(provider="offline")
        hub = translator.TranslationHub(service=translator.TranslatorService(cfg))

        created, first = hub.submit_sync(
            {"msg_id": "msg-100", "sender": "laptop", "text": "안녕하세요"}
        )
        self.assertTrue(created)
        self.assertEqual(first["translated_text"], "Hello")

        # 1) Duplicate msg_id returns cached item without re-translating
        created_dup, dup = hub.submit_sync(
            {"msg_id": "msg-100", "sender": "laptop", "text": "안녕하세요"}
        )
        self.assertFalse(created_dup)
        self.assertTrue(dup["duplicate_blocked"])

        # 2) Broadcast event re-injected verbatim
        with self.assertRaises(ValueError):
            hub.submit_sync(first)

        # 3) Role mismatch (phone socket attempting to emit sender='laptop')
        with self.assertRaises(ValueError):
            hub.submit_sync({"msg_id": "msg-101", "sender": "laptop", "text": "안녕"}, bound_role="phone")

        # 4) origin_msg_id referencing an already translated message
        with self.assertRaises(ValueError):
            hub.submit_sync(
                {"msg_id": "msg-102", "origin_msg_id": "msg-100", "sender": "phone", "text": "Hello"}
            )

        snap = hub.snapshot()
        self.assertEqual(snap["stats"]["total_translated"], 1)
        self.assertGreaterEqual(snap["loop_guard"]["blocked_total"], 4)

    def test_error_fallback_preserves_original_text(self):
        cfg = translator.TranslationConfig(provider="openai", openai_api_key="", allow_offline_fallback=False)
        svc = translator.TranslatorService(cfg)
        res = svc.translate_sync("원문 유지 테스트", sender="laptop")
        self.assertEqual(res.status, "error")
        self.assertEqual(res.translated_text, "원문 유지 테스트")
        self.assertIn("OPENAI_API_KEY", res.error or "")


class RelayTapIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_relay_translates_visible_ulab_streams_and_flags_encrypted_modes(self):
        upstreams = asyncio.Queue()
        up = await asyncio.start_server(lambda r, w: upstreams.put_nowait((r, w)), "127.0.0.1", 0)
        tmp = tempfile.TemporaryDirectory()
        try:
            status_path = Path(tmp.name) / "status.json"
            tx_path = Path(tmp.name) / "translations.json"
            svc = translator.TranslatorService(translator.TranslationConfig(provider="offline"))
            cfg = relay.Settings("lab", "127.0.0.1", "127.0.0.1", 43123, up.sockets[0].getsockname()[1])
            app = relay.Relay(cfg, status_path, half_close_timeout=0.5, translations=tx_path, translator_service=svc)
            front = await asyncio.start_server(app.accept, "127.0.0.1", 0)
            try:
                down_r, win_w = await asyncio.open_connection("127.0.0.1", front.sockets[0].getsockname()[1])
                up_r, phone_w = await asyncio.wait_for(upstreams.get(), 2)

                # ULAB0001 handshake: CH (73B c2s), SH (73B s2c), CF (41B c2s)
                ch = b"ULAB0001\x01" + (b"\x11" * 64)
                sh = b"ULAB0001\x02" + (b"\x22" * 64)
                cf = b"ULAB0001\x03" + (b"\x33" * 32)

                c2s_plain = build_visible_text_transfer(0, 0, bytes.fromhex("01" * 16), "안녕하세요")
                c2s_aes = build_encrypted_transfer(1, 4, bytes.fromhex("02" * 16), cipher_len=31)
                s2c_hmac = build_visible_text_transfer(3, 0, bytes.fromhex("03" * 16), "Hello! This is a test message.")

                c2s_wire = ch + cf + c2s_plain + c2s_aes
                s2c_wire = sh + s2c_hmac

                # Send in arbitrary small TCP chunks to verify stream reassembly
                for i in range(0, len(c2s_wire), 19):
                    win_w.write(c2s_wire[i : i + 19])
                    await win_w.drain()
                for i in range(0, len(s2c_wire), 23):
                    phone_w.write(s2c_wire[i : i + 23])
                    await phone_w.drain()

                # Wire bytes must arrive 100% untouched at both endpoints
                self.assertEqual(await asyncio.wait_for(up_r.readexactly(len(c2s_wire)), 3), c2s_wire)
                self.assertEqual(await asyncio.wait_for(down_r.readexactly(len(s2c_wire)), 3), s2c_wire)

                win_w.write_eof()
                phone_w.write_eof()
                await asyncio.wait_for(app.wait_idle(), 3)
                await asyncio.wait_for(app.wait_translations(), 3)
                app.publish()

                # status.json stays clean of payload text
                raw_status = status_path.read_text(encoding="utf-8")
                self.assertNotIn("안녕하세요", raw_status)

                exported = json.loads(tx_path.read_text(encoding="utf-8"))
                by_id = {item["msg_id"]: item for item in exported["items"]}
                self.assertEqual(len(by_id), 3)

                m_plain = by_id["01" * 16]
                self.assertEqual(m_plain["sender"], "laptop")
                self.assertEqual(m_plain["wire_mode"], "PLAINTEXT")
                self.assertEqual(m_plain["translated_text"], "Hello")

                m_aes = by_id["02" * 16]
                self.assertEqual(m_aes["status"], "encrypted")
                self.assertEqual(m_aes["wire_mode"], "AES256GCM")

                m_hmac = by_id["03" * 16]
                self.assertEqual(m_hmac["sender"], "phone")
                self.assertEqual(m_hmac["wire_mode"], "HMACSHA256")
                self.assertIn("안녕하세요", m_hmac["translated_text"])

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


class DashboardTranslationApiTests(unittest.TestCase):
    def test_dashboard_http_translate_rules_and_relay_ingestion(self):
        import dashboard

        with tempfile.TemporaryDirectory() as tmp:
            tx_file = Path(tmp) / "translations.json"
            tx_file.write_text(
                json.dumps(
                    {
                        "updated_utc": "2026-12-07T00:00:00Z",
                        "items": [
                            {
                                "msg_id": "relay-item-1",
                                "sender": "laptop",
                                "recipient": "phone",
                                "source_lang": "ko",
                                "target_lang": "en",
                                "detected_lang": "ko",
                                "text": "연결되었습니다",
                                "translated_text": "Connected",
                                "timestamp": "2026-12-07T00:00:00Z",
                                "latency_ms": 0.4,
                                "provider": "offline",
                                "wire_mode": "PLAINTEXT",
                                "status": "ok",
                                "error": None,
                                "is_translated": True,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            old_env = os.environ.get("ULAB_TRANSLATIONS_PATH")
            os.environ["ULAB_TRANSLATIONS_PATH"] = str(tx_file)
            dashboard.TRANSLATION_HUB = translator.TranslationHub(
                service=translator.TranslatorService(translator.TranslationConfig(provider="offline"))
            )
            httpd = ThreadingHTTPServer(("127.0.0.1", 0), dashboard.Page)
            port = httpd.server_port
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                base = f"http://127.0.0.1:{port}"
                with urllib.request.urlopen(f"{base}/api/status", timeout=3) as r:
                    st = json.loads(r.read().decode("utf-8"))
                token = st["token"]
                self.assertEqual(len(st["translation"]["items"]), 1)
                self.assertEqual(st["translation"]["items"][0]["msg_id"], "relay-item-1")

                req_body = json.dumps(
                    {
                        "msg_id": "ui-msg-1",
                        "sender": "phone",
                        "source_lang": "auto",
                        "target_lang": "auto",
                        "text": "ありがとうございます",
                    }
                ).encode("utf-8")
                req = urllib.request.Request(
                    f"{base}/api/translate",
                    data=req_body,
                    method="POST",
                    headers={
                        "Content-Type": "application/json",
                        "X-ULAB-Token": token,
                        "Origin": base,
                    },
                )
                with urllib.request.urlopen(req, timeout=3) as r:
                    out = json.loads(r.read().decode("utf-8"))
                self.assertTrue(out["ok"])
                self.assertTrue(out["value"]["created"])
                self.assertEqual(out["value"]["message"]["translated_text"], "감사합니다")
            finally:
                httpd.shutdown()
                httpd.server_close()
                if old_env is None:
                    os.environ.pop("ULAB_TRANSLATIONS_PATH", None)
                else:
                    os.environ["ULAB_TRANSLATIONS_PATH"] = old_env


if __name__ == "__main__":
    unittest.main()
