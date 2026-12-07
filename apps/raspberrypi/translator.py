#!/usr/bin/env python3
"""Real-time bidirectional translation, echo-loop guard, and passive ULAB v1 stream tap for Pi 5."""
from __future__ import annotations

import asyncio
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import struct
import threading
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request
import uuid

MODE_NAMES: dict[int, str] = {
    0: "PLAINTEXT",
    1: "AES256GCM",
    2: "CHACHA20POLY1305",
    3: "HMACSHA256",
}

SUPPORTED_LANG_NAMES: dict[str, str] = {
    "ko": "Korean",
    "en": "English",
    "ja": "Japanese",
    "zh": "Chinese",
    "es": "Spanish",
    "fr": "French",
    "de": "German",
    "ru": "Russian",
}

DEEPL_LANG_MAP: dict[str, str] = {k: k.upper() for k in SUPPORTED_LANG_NAMES}

MAX_RECORD_LEN = 1048576
MAX_TRANSLATE_TEXT_BYTES = 65536


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def peer_of(sender: str) -> str:
    return "phone" if sender == "laptop" else "laptop"


def load_env_file(path: Path | None = None) -> None:
    """Lightweight stdlib .env loader (no external dependency required on Pi OS)."""
    candidates = [path] if path else [
        Path(os.environ.get("ULAB_TRANSLATOR_ENV", "")) if os.environ.get("ULAB_TRANSLATOR_ENV") else None,
        Path("/etc/ulab/translator.env"),
        Path.cwd() / ".env",
        Path(__file__).resolve().parent / ".env",
    ]
    for candidate in candidates:
        if not candidate or not candidate.is_file():
            continue
        try:
            for raw_line in candidate.read_text(encoding="utf-8").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                key = key.strip()
                val = val.strip().strip("'\"")
                if key and key not in os.environ:
                    os.environ[key] = val
        except OSError:
            continue


def parse_auto_rules(raw: str) -> dict[str, str]:
    rules: dict[str, str] = {
        "ko": "en",
        "en": "ko",
        "ja": "ko",
        "zh": "ko",
        "default": "ko",
    }
    if not raw or not raw.strip():
        return rules
    for item in raw.split(","):
        token = item.strip()
        if not token:
            continue
        sep = "->" if "->" in token else ":"
        if sep not in token:
            continue
        src, dst = token.split(sep, 1)
        src_clean = src.strip().lower()
        dst_clean = dst.strip().lower()
        if src_clean == "*":
            src_clean = "default"
        if src_clean and dst_clean:
            rules[src_clean] = dst_clean
    return rules


def format_auto_rules(rules: dict[str, str]) -> str:
    return ",".join(f"{k}:{v}" for k, v in rules.items())


def detect_language(text: str) -> str:
    """Unicode script & lexical heuristic detector for ko, en, ja, zh, ru, es, fr, de."""
    cleaned = text.strip()
    if not cleaned:
        return "en"

    hangul = kana = cjk = cyrillic = latin = 0
    for ch in cleaned:
        code = ord(ch)
        if (0xAC00 <= code <= 0xD7A3) or (0x1100 <= code <= 0x11FF) or (0x3130 <= code <= 0x318F):
            hangul += 1
        elif (0x3040 <= code <= 0x309F) or (0x30A0 <= code <= 0x30FF) or (0xFF65 <= code <= 0xFF9F):
            kana += 1
        elif 0x4E00 <= code <= 0x9FFF:
            cjk += 1
        elif 0x0400 <= code <= 0x04FF:
            cyrillic += 1
        elif ("a" <= ch <= "z") or ("A" <= ch <= "Z") or (0x00C0 <= code <= 0x024F):
            latin += 1

    if hangul > 0 and hangul >= kana:
        return "ko"
    if kana > 0:
        return "ja"
    if cjk > 0:
        return "zh"
    if cyrillic > 0:
        return "ru"
    if latin > 0:
        lower = f" {cleaned.lower()} "
        if any(ch in lower for ch in ("¿", "¡", "ñ")) or any(w in lower for w in (" hola ", " gracias ")):
            return "es"
        if any(w in lower for w in (" bonjour ", " merci ")):
            return "fr"
        if "ß" in lower or any(w in lower for w in (" hallo ", " danke ")):
            return "de"
        return "en"
    return "en"


class OfflineDictionaryTranslator:
    """Zero-network deterministic offline translator for air-gapped USB-only Raspberry Pi labs."""

    KO_TO_EN_PHRASES: dict[str, str] = {
        "안녕하세요": "Hello",
        "안녕": "Hi",
        "안녕, usb": "Hello, USB",
        "반갑습니다": "Nice to meet you",
        "감사합니다": "Thank you",
        "고맙습니다": "Thank you",
        "죄송합니다": "I am sorry",
        "네": "Yes",
        "아니요": "No",
        "확인했습니다": "Confirmed",
        "알겠습니다": "Understood",
        "잠시만 기다려 주세요": "Please wait a moment",
        "잘 들리나요": "Can you hear me well",
        "연결되었습니다": "Connected",
        "연결이 끊어졌습니다": "Disconnected",
        "테스트 메시지입니다": "This is a test message",
        "실시간 양방향 번역 테스트입니다": "This is a real-time bidirectional translation test",
        "노트북에서 보낸 메시지입니다": "This is a message sent from the laptop",
        "휴대폰에서 보낸 메시지입니다": "This is a message sent from the phone",
        "아이폰에서 보낸 메시지입니다": "This is a message sent from the iPhone",
        "라즈베리파이 중계기가 정상 작동합니다": "The Raspberry Pi relay is working properly",
        "평문 전송 실험입니다": "This is a plaintext transfer experiment",
        "파일 전송이 완료되었습니다": "File transfer is complete",
        "준비되었습니다": "Ready",
    }

    EN_TO_KO_PHRASES: dict[str, str] = {
        "hello": "안녕하세요",
        "hi": "안녕",
        "hello, usb": "안녕, USB",
        "good morning": "좋은 아침입니다",
        "nice to meet you": "만나서 반갑습니다",
        "how are you": "어떻게 지내시나요",
        "thank you": "감사합니다",
        "thanks": "고맙습니다",
        "sorry": "죄송합니다",
        "i am sorry": "죄송합니다",
        "yes": "네",
        "no": "아니요",
        "ok": "확인했습니다",
        "okay": "알겠습니다",
        "confirmed": "확인했습니다",
        "understood": "알겠습니다",
        "please wait": "잠시만 기다려 주세요",
        "please wait a moment": "잠시만 기다려 주세요",
        "connected": "연결되었습니다",
        "disconnected": "연결이 끊어졌습니다",
        "this is a test message": "테스트 메시지입니다",
        "test message": "테스트 메시지입니다",
        "this is a message from the phone": "휴대폰에서 보낸 메시지입니다",
        "this is a message from the iphone": "아이폰에서 보낸 메시지입니다",
        "this is a message from the laptop": "노트북에서 보낸 메시지입니다",
        "can you see this message": "이 메시지가 보이시나요",
        "file transfer is complete": "파일 전송이 완료되었습니다",
        "ready": "준비되었습니다",
    }

    JA_TO_KO_PHRASES: dict[str, str] = {
        "こんにちは": "안녕하세요",
        "おはようございます": "좋은 아침입니다",
        "こんばんは": "안녕하세요",
        "ありがとうございます": "감사합니다",
        "ありがとう": "고마워요",
        "すみません": "죄송합니다",
        "はい": "네",
        "いいえ": "아니요",
        "わかりました": "알겠습니다",
        "少々お待ちください": "잠시만 기다려 주세요",
        "テストメッセージです": "테스트 메시지입니다",
        "接続しました": "연결되었습니다",
        "よろしくお願いします": "잘 부탁드립니다",
    }

    KO_TO_JA_PHRASES: dict[str, str] = {v: k for k, v in JA_TO_KO_PHRASES.items()}

    ZH_TO_KO_PHRASES: dict[str, str] = {
        "你好": "안녕하세요",
        "谢谢": "감사합니다",
        "对不起": "죄송합니다",
        "是的": "네",
        "好的": "알겠습니다",
        "测试消息": "테스트 메시지",
    }

    KO_TO_EN_WORDS: dict[str, str] = {
        "노트북": "laptop",
        "휴대폰": "phone",
        "아이폰": "iPhone",
        "윈도우": "Windows",
        "라즈베리파이": "Raspberry Pi",
        "중계기": "relay",
        "패킷": "packet",
        "평문": "plaintext",
        "암호화": "encryption",
        "메시지": "message",
        "번역": "translation",
        "번역기": "translator",
        "실시간": "real-time",
        "양방향": "bidirectional",
        "연결": "connection",
        "성공": "success",
        "실패": "failure",
        "오류": "error",
        "테스트": "test",
        "전송": "transfer",
        "수신": "receive",
        "발신": "send",
        "파일": "file",
        "이미지": "image",
        "확인": "check",
        "완료": "completed",
        "정상": "normal",
    }

    EN_TO_KO_WORDS: dict[str, str] = {
        "laptop": "노트북",
        "windows": "윈도우",
        "phone": "휴대폰",
        "iphone": "아이폰",
        "raspberry": "라즈베리",
        "pi": "파이",
        "relay": "중계기",
        "packet": "패킷",
        "plaintext": "평문",
        "encrypted": "암호화됨",
        "message": "메시지",
        "translate": "번역",
        "translation": "번역",
        "translator": "번역기",
        "realtime": "실시간",
        "real-time": "실시간",
        "bidirectional": "양방향",
        "connection": "연결",
        "connected": "연결됨",
        "success": "성공",
        "error": "오류",
        "test": "테스트",
        "transfer": "전송",
        "sent": "전송됨",
        "received": "수신됨",
        "file": "파일",
        "image": "이미지",
        "check": "확인",
        "complete": "완료",
        "hello": "안녕하세요",
        "thanks": "감사합니다",
    }

    KO_PARTICLES = ("에서", "으로", "에게", "입니다", "습니다", "해요", "은", "는", "이", "가", "을", "를", "의", "에", "도", "로")

    @classmethod
    def translate(cls, text: str, source_lang: str, target_lang: str) -> str:
        stripped = text.strip()
        if not stripped or source_lang == target_lang:
            return text

        m = re.match(r"^(.*?)([.?!~。？！]+)?$", stripped, re.DOTALL)
        core = (m.group(1) if m else stripped).strip()
        punct = m.group(2) if m and m.group(2) else ""
        pair = (source_lang, target_lang)

        if pair == ("ko", "en"):
            norm = re.sub(r"\s+", " ", core)
            low = norm.lower()
            for k, v in cls.KO_TO_EN_PHRASES.items():
                if low == k.lower():
                    return v + punct
            return cls._ko_tokens_to_en(norm) + punct

        if pair == ("en", "ko"):
            norm = re.sub(r"\s+", " ", core.lower())
            if norm in cls.EN_TO_KO_PHRASES:
                out_p = "?" if "?" in punct else ("!" if "!" in punct else ("." if "." in punct else ""))
                return cls.EN_TO_KO_PHRASES[norm] + out_p
            return cls._en_tokens_to_ko(core) + punct

        if pair == ("ja", "ko"):
            norm = core.replace(" ", "")
            if norm in cls.JA_TO_KO_PHRASES:
                return cls.JA_TO_KO_PHRASES[norm] + ("?" if "？" in punct or "?" in punct else "")
            out = core
            for jp, ko in sorted(cls.JA_TO_KO_PHRASES.items(), key=lambda kv: len(kv[0]), reverse=True):
                out = out.replace(jp, ko)
            if out != core:
                return out + punct
            return f"[JA→KO 오프라인] {stripped}"

        if pair == ("ko", "ja"):
            norm = re.sub(r"\s+", " ", core)
            if norm in cls.KO_TO_JA_PHRASES:
                return cls.KO_TO_JA_PHRASES[norm] + punct
            return f"[KO→JA 오프라인] {stripped}"

        if pair == ("zh", "ko"):
            norm = core.replace(" ", "")
            if norm in cls.ZH_TO_KO_PHRASES:
                return cls.ZH_TO_KO_PHRASES[norm] + punct
            return f"[ZH→KO 오프라인] {stripped}"

        if source_lang in ("ja", "zh") and target_lang == "en":
            mid = cls.translate(core, source_lang, "ko")
            if not mid.startswith("["):
                return cls.translate(mid, "ko", "en") + punct

        return f"[{source_lang.upper()}→{target_lang.upper()} offline] {stripped}"

    @classmethod
    def _ko_tokens_to_en(cls, text: str) -> str:
        working = text
        replaced = False
        for ko_p, en_p in sorted(cls.KO_TO_EN_PHRASES.items(), key=lambda kv: len(kv[0]), reverse=True):
            if ko_p in working:
                working = working.replace(ko_p, en_p)
                replaced = True
        out: list[str] = []
        for tok in working.split():
            if tok in cls.KO_TO_EN_WORDS:
                out.append(cls.KO_TO_EN_WORDS[tok])
                replaced = True
                continue
            hit = False
            for part in cls.KO_PARTICLES:
                if tok.endswith(part) and len(tok) > len(part):
                    stem = tok[: -len(part)]
                    if stem in cls.KO_TO_EN_WORDS:
                        en_w = cls.KO_TO_EN_WORDS[stem]
                        out.append(f"from {en_w}" if part == "에서" else en_w)
                        hit = replaced = True
                        break
            if not hit:
                out.append(tok)
        joined = " ".join(out).strip()
        if replaced and joined:
            return joined[0].upper() + joined[1:]
        return f"[EN offline] {text}"

    @classmethod
    def _en_tokens_to_ko(cls, text: str) -> str:
        working = text
        replaced = False
        for en_p, ko_p in sorted(cls.EN_TO_KO_PHRASES.items(), key=lambda kv: len(kv[0]), reverse=True):
            if len(en_p.split()) >= 2 and en_p in working.lower():
                working = re.compile(re.escape(en_p), re.IGNORECASE).sub(ko_p, working)
                replaced = True
        out: list[str] = []
        for tok in working.split():
            clean = re.sub(r"^[^a-zA-Z0-9-]+|[^a-zA-Z0-9-]+$", "", tok).lower()
            if clean in {"a", "an", "the", "is", "are", "am"}:
                continue
            if clean in cls.EN_TO_KO_WORDS:
                out.append(cls.EN_TO_KO_WORDS[clean])
                replaced = True
            else:
                out.append(tok)
        joined = " ".join(out).strip()
        return joined if (replaced and joined) else f"[KO 오프라인] {text}"


@dataclass
class TranslationConfig:
    provider: str = "offline"
    timeout_sec: float = 4.0
    allow_offline_fallback: bool = True
    auto_lang_rules: dict[str, str] = field(default_factory=lambda: parse_auto_rules(""))
    laptop_default_target_lang: str = "auto"
    phone_default_target_lang: str = "auto"
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"
    openai_base_url: str = "https://api.openai.com/v1"
    deepl_api_key: str = ""
    deepl_api_url: str = "https://api-free.deepl.com/v2/translate"
    google_api_key: str = ""

    @classmethod
    def from_env(cls) -> "TranslationConfig":
        load_env_file()
        # Default to 'auto' (uses external key if set -> keyless web -> instant offline fallback)
        # Note: USB-only air-gapped Pi seamlessly falls back to offline within timeout.
        return cls(
            provider=os.environ.get("TRANSLATOR_PROVIDER", "auto").strip().lower() or "auto",
            timeout_sec=float(os.environ.get("TRANSLATE_TIMEOUT_SEC", "3.5")),
            allow_offline_fallback=os.environ.get("ALLOW_OFFLINE_FALLBACK", "true").strip().lower()
            in ("1", "true", "yes", "on"),
            auto_lang_rules=parse_auto_rules(
                os.environ.get("AUTO_LANG_RULES", "ko:en,en:ko,ja:ko,zh:ko,default:ko")
            ),
            laptop_default_target_lang=os.environ.get("LAPTOP_DEFAULT_TARGET_LANG", "auto").strip().lower() or "auto",
            phone_default_target_lang=os.environ.get("PHONE_DEFAULT_TARGET_LANG", "auto").strip().lower() or "auto",
            openai_api_key=os.environ.get("OPENAI_API_KEY", "").strip(),
            openai_model=os.environ.get("OPENAI_MODEL", "gpt-4o-mini").strip(),
            openai_base_url=os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1").strip().rstrip("/"),
            deepl_api_key=os.environ.get("DEEPL_API_KEY", "").strip(),
            deepl_api_url=os.environ.get("DEEPL_API_URL", "https://api-free.deepl.com/v2/translate").strip(),
            google_api_key=os.environ.get("GOOGLE_TRANSLATE_API_KEY", "").strip(),
        )

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "timeout_sec": self.timeout_sec,
            "allow_offline_fallback": self.allow_offline_fallback,
            "auto_lang_rules": dict(self.auto_lang_rules),
            "auto_lang_rules_str": format_auto_rules(self.auto_lang_rules),
            "laptop_default_target_lang": self.laptop_default_target_lang,
            "phone_default_target_lang": self.phone_default_target_lang,
            "configured_keys": {
                "openai": bool(self.openai_api_key),
                "deepl": bool(self.deepl_api_key),
                "google": bool(self.google_api_key),
            },
        }


@dataclass
class TranslationResult:
    source_lang: str
    target_lang: str
    detected_lang: str
    translated_text: str
    provider: str
    latency_ms: float
    status: str = "ok"
    error: str | None = None


class TranslatorService:
    """Stdlib-only multi-backend translator supporting sync and non-blocking async execution."""

    def __init__(self, config: TranslationConfig | None = None) -> None:
        self.config = config or TranslationConfig.from_env()
        self._lock = threading.Lock()
        self.custom_hook: Callable[[str, str, str], str] | None = None

    def update_rules(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            rules = payload.get("auto_lang_rules")
            if isinstance(rules, str):
                self.config.auto_lang_rules = parse_auto_rules(rules)
            elif isinstance(rules, dict):
                merged = dict(self.config.auto_lang_rules)
                for k, v in rules.items():
                    if k and v:
                        merged[str(k).strip().lower()] = str(v).strip().lower()
                self.config.auto_lang_rules = merged

            for key in ("laptop_default_target_lang", "phone_default_target_lang"):
                if payload.get(key) is not None:
                    setattr(self.config, key, str(payload[key]).strip().lower() or "auto")

            if payload.get("provider"):
                p = str(payload["provider"]).strip().lower()
                if p in ("auto", "offline", "google_free", "mymemory", "openai", "deepl", "google"):
                    self.config.provider = p
            return self.config.to_public_dict()

    def resolve_languages(
        self,
        text: str,
        sender: str,
        source_lang: str = "auto",
        target_lang: str = "auto",
    ) -> tuple[str, str, str]:
        detected = detect_language(text)
        src_raw = (source_lang or "auto").strip().lower()
        dst_raw = (target_lang or "auto").strip().lower()
        resolved_src = detected if src_raw in ("auto", "") else src_raw

        with self._lock:
            if dst_raw not in ("auto", ""):
                resolved_dst = dst_raw
            else:
                override = (
                    self.config.laptop_default_target_lang
                    if sender == "laptop"
                    else self.config.phone_default_target_lang
                )
                if override not in ("auto", ""):
                    resolved_dst = override
                else:
                    resolved_dst = self.config.auto_lang_rules.get(
                        resolved_src,
                        self.config.auto_lang_rules.get("default", "ko"),
                    )
                    if resolved_dst == resolved_src:
                        resolved_dst = "en" if resolved_src == "ko" else "ko"
        return resolved_src, resolved_dst, detected

    def translate_sync(
        self,
        text: str,
        *,
        sender: str = "laptop",
        source_lang: str = "auto",
        target_lang: str = "auto",
    ) -> TranslationResult:
        t0 = time.perf_counter()
        resolved_src, resolved_dst, detected = self.resolve_languages(text, sender, source_lang, target_lang)

        if not text or not text.strip():
            return TranslationResult(
                resolved_src, resolved_dst, detected, text, "passthrough",
                round((time.perf_counter() - t0) * 1000, 2), "ok"
            )
        if resolved_src == resolved_dst and self.custom_hook is None:
            return TranslationResult(
                resolved_src, resolved_dst, detected, text, "same_lang",
                round((time.perf_counter() - t0) * 1000, 2), "ok"
            )

        try:
            if self.custom_hook is not None:
                out = self.custom_hook(text, resolved_src, resolved_dst)
                return TranslationResult(
                    resolved_src, resolved_dst, detected, out, "custom_hook",
                    round((time.perf_counter() - t0) * 1000, 2), "ok"
                )
            out, used = self._dispatch(text, resolved_src, resolved_dst)
            return TranslationResult(
                resolved_src, resolved_dst, detected, out, used,
                round((time.perf_counter() - t0) * 1000, 2), "ok"
            )
        except Exception as exc:
            return TranslationResult(
                resolved_src, resolved_dst, detected, text, self.config.provider,
                round((time.perf_counter() - t0) * 1000, 2), "error",
                f"{type(exc).__name__}: {exc}"
            )

    async def translate_async(
        self,
        text: str,
        *,
        sender: str = "laptop",
        source_lang: str = "auto",
        target_lang: str = "auto",
    ) -> TranslationResult:
        return await asyncio.to_thread(
            self.translate_sync,
            text,
            sender=sender,
            source_lang=source_lang,
            target_lang=target_lang,
        )

    def _dispatch(self, text: str, src: str, dst: str) -> tuple[str, str]:
        mode = self.config.provider
        if mode == "offline":
            return OfflineDictionaryTranslator.translate(text, src, dst), "offline"
        if mode == "openai":
            return self._call_openai(text, src, dst), "openai"
        if mode == "deepl":
            return self._call_deepl(text, src, dst), "deepl"
        if mode == "google":
            return self._call_google_cloud(text, src, dst), "google"
        if mode == "mymemory":
            try:
                return self._call_mymemory(text, src, dst), "mymemory"
            except Exception:
                if self.config.allow_offline_fallback:
                    return OfflineDictionaryTranslator.translate(text, src, dst), "offline"
                raise
        if mode == "google_free":
            try:
                return self._call_google_free(text, src, dst), "google_free"
            except Exception:
                try:
                    return self._call_mymemory(text, src, dst), "mymemory"
                except Exception:
                    if self.config.allow_offline_fallback:
                        return OfflineDictionaryTranslator.translate(text, src, dst), "offline"
                    raise

        # mode == "auto"
        if self.config.openai_api_key:
            try:
                return self._call_openai(text, src, dst), "openai"
            except Exception:
                if not self.config.allow_offline_fallback:
                    raise
        if self.config.deepl_api_key:
            try:
                return self._call_deepl(text, src, dst), "deepl"
            except Exception:
                if not self.config.allow_offline_fallback:
                    raise
        if self.config.google_api_key:
            try:
                return self._call_google_cloud(text, src, dst), "google"
            except Exception:
                if not self.config.allow_offline_fallback:
                    raise
        try:
            return self._call_google_free(text, src, dst), "google_free"
        except Exception:
            try:
                return self._call_mymemory(text, src, dst), "mymemory"
            except Exception:
                if self.config.allow_offline_fallback:
                    return OfflineDictionaryTranslator.translate(text, src, dst), "offline"
                raise

    def _http_json(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> Any:
        raw = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=raw, method=method)
        req.add_header("User-Agent", "USBLinkLab-PiTranslator/1.0")
        if body is not None:
            req.add_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        with urllib.request.urlopen(req, timeout=timeout or self.config.timeout_sec) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def _call_mymemory(self, text: str, src: str, dst: str) -> str:
        qs = urllib.parse.urlencode({"q": text, "langpair": f"{src}|{dst}"})
        payload = self._http_json(
            f"https://api.mymemory.translated.net/get?{qs}",
            timeout=min(3.0, self.config.timeout_sec),
        )
        if not isinstance(payload, dict) or int(payload.get("responseStatus") or 0) != 200:
            raise ValueError("mymemory error status")
        result = str((payload.get("responseData") or {}).get("translatedText") or "").strip()
        if not result or result.upper().startswith("MYMEMORY WARNING"):
            raise ValueError("empty or rate-limited mymemory result")
        return result

    def _call_google_free(self, text: str, src: str, dst: str) -> str:
        qs = urllib.parse.urlencode({"client": "gtx", "sl": src, "tl": dst, "dt": "t", "q": text})
        payload = self._http_json(
            f"https://translate.googleapis.com/translate_a/single?{qs}",
            timeout=min(2.2, self.config.timeout_sec),
        )
        if not isinstance(payload, list) or not payload or not isinstance(payload[0], list):
            raise ValueError("unexpected google_free payload")
        result = "".join(seg[0] for seg in payload[0] if isinstance(seg, list) and seg and isinstance(seg[0], str)).strip()
        if not result:
            raise ValueError("empty google_free result")
        return result

    def _call_openai(self, text: str, src: str, dst: str) -> str:
        if not self.config.openai_api_key:
            raise RuntimeError("OPENAI_API_KEY missing")
        src_name = SUPPORTED_LANG_NAMES.get(src, src)
        dst_name = SUPPORTED_LANG_NAMES.get(dst, dst)
        data = self._http_json(
            f"{self.config.openai_base_url}/chat/completions",
            method="POST",
            headers={"Authorization": f"Bearer {self.config.openai_api_key}"},
            body={
                "model": self.config.openai_model,
                "temperature": 0.1,
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            f"Translate from {src_name} ({src}) to {dst_name} ({dst}). "
                            "Output ONLY the translated text."
                        ),
                    },
                    {"role": "user", "content": text},
                ],
            },
        )
        return str(data["choices"][0]["message"]["content"]).strip()

    def _call_deepl(self, text: str, src: str, dst: str) -> str:
        if not self.config.deepl_api_key:
            raise RuntimeError("DEEPL_API_KEY missing")
        data = self._http_json(
            self.config.deepl_api_url,
            method="POST",
            headers={"Authorization": f"DeepL-Auth-Key {self.config.deepl_api_key}"},
            body={
                "text": [text],
                "source_lang": DEEPL_LANG_MAP.get(src, src.upper()),
                "target_lang": DEEPL_LANG_MAP.get(dst, dst.upper()),
            },
        )
        return str(data["translations"][0]["text"]).strip()

    def _call_google_cloud(self, text: str, src: str, dst: str) -> str:
        if not self.config.google_api_key:
            raise RuntimeError("GOOGLE_TRANSLATE_API_KEY missing")
        qs = urllib.parse.urlencode({"key": self.config.google_api_key})
        data = self._http_json(
            f"https://translation.googleapis.com/language/translate/v2?{qs}",
            method="POST",
            body={"q": text, "source": src, "target": dst, "format": "text"},
        )
        return str(data["data"]["translations"][0]["translatedText"]).strip()


class EchoLoopGuard:
    """Thread-safe msg_id LRU+TTL cache and sender/flag checks preventing echo re-translation."""

    def __init__(self, max_size: int = 2048, ttl_sec: float = 3600.0) -> None:
        self.max_size = max(128, max_size)
        self.ttl_sec = max(10.0, ttl_sec)
        self._lock = threading.Lock()
        self._completed: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
        self._in_flight: set[str] = set()
        self.blocked_total: int = 0
        self.blocked_reasons: dict[str, int] = {}

    def _block(self, reason: str) -> None:
        self.blocked_total += 1
        self.blocked_reasons[reason] = self.blocked_reasons.get(reason, 0) + 1

    def _prune(self) -> None:
        cutoff = time.monotonic() - self.ttl_sec
        while self._completed:
            _, (ts, _) = next(iter(self._completed.items()))
            if ts < cutoff:
                self._completed.popitem(last=False)
            else:
                break

    def inspect_and_claim(
        self,
        payload: dict[str, Any],
        *,
        bound_role: str = "dashboard",
    ) -> tuple[bool, str, dict[str, Any] | None]:
        with self._lock:
            self._prune()
            ev = str(payload.get("event") or payload.get("type") or "").strip().lower()
            if ev in ("translated_message", "loop_blocked", "system", "pong"):
                self._block("server_event_echo")
                return False, "server_event_echo", None
            if payload.get("is_translated") is True:
                self._block("already_translated_flag")
                return False, "already_translated_flag", None
            existing = payload.get("translated_text")
            if isinstance(existing, str) and existing.strip():
                self._block("translated_text_present")
                return False, "translated_text_present", None

            raw_sender = payload.get("sender")
            sender = bound_role if (raw_sender is None and bound_role in ("laptop", "phone")) else str(raw_sender or "").strip().lower()
            if sender not in ("laptop", "phone"):
                return False, "invalid_sender", None
            if bound_role in ("laptop", "phone") and sender != bound_role:
                self._block("sender_role_mismatch")
                return False, "sender_role_mismatch", None

            origin_id = str(payload.get("origin_msg_id") or "").strip()
            if origin_id and (origin_id in self._completed or origin_id in self._in_flight):
                self._block("origin_msg_id_loop")
                return False, "origin_msg_id_loop", None

            raw_id = str(payload.get("msg_id") or "").strip()
            msg_id = raw_id if raw_id else uuid.uuid4().hex
            if msg_id in self._completed:
                _, record = self._completed[msg_id]
                self._completed.move_to_end(msg_id)
                self._block("duplicate_msg_id")
                return False, "duplicate_msg_id", dict(record)
            if msg_id in self._in_flight:
                self._block("inflight_duplicate_msg_id")
                return False, "inflight_duplicate_msg_id", None

            self._in_flight.add(msg_id)
            return True, msg_id, None

    def has_seen(self, msg_id: str) -> bool:
        with self._lock:
            return msg_id in self._completed or msg_id in self._in_flight

    def commit(self, msg_id: str, record: dict[str, Any]) -> None:
        with self._lock:
            self._in_flight.discard(msg_id)
            self._completed[msg_id] = (time.monotonic(), dict(record))
            self._completed.move_to_end(msg_id)
            while len(self._completed) > self.max_size:
                self._completed.popitem(last=False)

    def release(self, msg_id: str) -> None:
        with self._lock:
            self._in_flight.discard(msg_id)

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "cached_msg_ids": len(self._completed),
                "blocked_total": self.blocked_total,
                "blocked_reasons": dict(self.blocked_reasons),
            }


@dataclass
class _WireItem:
    item_id: str
    mode: int
    kind: str | None = None
    expected_size: int | None = None
    meta_seen: bool = False
    chunks: int = 0
    data_bytes: int = 0
    truncated: bool = False
    sha: Any = field(default_factory=hashlib.sha256)
    text_buf: bytearray = field(default_factory=bytearray)


@dataclass
class _DirectionState:
    direction: str  # "c2s" (Windows/laptop -> iPhone/phone) or "s2c" (iPhone/phone -> Windows/laptop)
    buf: bytearray = field(default_factory=bytearray)
    app_phase: bool = False
    ch_seen: bool = False
    opaque: bool = False
    active: _WireItem | None = None


class UlabStreamTap:
    """
    Passive, bounded ULAB v1 wire parser for Relay.pump().
    Never mutates or delays forwarded TCP bytes. Non-ULAB streams immediately turn opaque.
    """

    def __init__(self, on_observation: Callable[[dict[str, Any]], None]) -> None:
        self.on_observation = on_observation
        self._dirs: dict[str, _DirectionState] = {
            "c2s": _DirectionState("c2s"),
            "s2c": _DirectionState("s2c"),
        }

    def feed(self, direction: str, data: bytes) -> None:
        state = self._dirs.get(direction)
        if state is None or state.opaque or not data:
            return
        state.buf.extend(data)
        if len(state.buf) > MAX_RECORD_LEN + 128:
            state.opaque = True
            state.buf.clear()
            state.active = None
            return
        try:
            self._drain(state)
        except Exception:
            state.opaque = True
            state.buf.clear()
            state.active = None

    def _drain(self, state: _DirectionState) -> None:
        buf = state.buf
        while buf and not state.opaque:
            if not state.app_phase:
                if len(buf) < 4:
                    return
                if bytes(buf[:4]) != b"ULAB":
                    state.opaque = True
                    buf.clear()
                    return
                if len(buf) < 9:
                    return
                magic = bytes(buf[:8])
                typ = buf[8]
                if magic == b"ULABP001":
                    if len(buf) < 11:
                        return
                    plen = struct.unpack(">H", buf[9:11])[0]
                    if typ < 1 or typ > 6 or (typ <= 4 and not (1 <= plen <= 512)) or (typ >= 5 and plen != 32):
                        state.opaque = True
                        buf.clear()
                        return
                    if len(buf) < 11 + plen:
                        return
                    del buf[: 11 + plen]
                    continue
                if magic == b"ULAB0001":
                    if state.direction == "c2s" and typ == 1 and not state.ch_seen:
                        if len(buf) < 73:
                            return
                        del buf[:73]
                        state.ch_seen = True
                        continue
                    if state.direction == "c2s" and typ == 3 and state.ch_seen:
                        if len(buf) < 41:
                            return
                        del buf[:41]
                        state.app_phase = True
                        continue
                    if state.direction == "s2c" and typ == 2:
                        if len(buf) < 73:
                            return
                        del buf[:73]
                        state.app_phase = True
                        continue
                state.opaque = True
                buf.clear()
                return

            # Application frame phase
            if len(buf) < 4:
                return
            length = struct.unpack(">I", buf[:4])[0]
            if length < 72 or length > MAX_RECORD_LEN:
                state.opaque = True
                buf.clear()
                return
            if len(buf) < 44:
                return
            version = buf[4]
            frame_type = buf[5]
            mode = buf[6]
            flags = buf[7]
            body_len = struct.unpack(">I", buf[40:44])[0]
            control = frame_type == 1 or frame_type >= 5
            overhead = 32 if (control or mode == 3) else (0 if mode == 0 else 16)
            if (
                version != 1
                or frame_type not in (1, 2, 3, 4, 5, 6, 7)
                or mode not in MODE_NAMES
                or flags != 0
                or length != 72 + body_len + overhead
            ):
                state.opaque = True
                buf.clear()
                return
            if len(buf) < 4 + length:
                return

            item_id = bytes(buf[16:32]).hex()
            chunk_index = struct.unpack(">Q", buf[32:40])[0]
            body = bytes(buf[76 : 76 + body_len])
            del buf[: 4 + length]
            self._handle_frame(state, frame_type, mode, item_id, chunk_index, body_len, body)

    def _handle_frame(
        self,
        state: _DirectionState,
        frame_type: int,
        mode: int,
        item_id: str,
        chunk_index: int,
        body_len: int,
        body: bytes,
    ) -> None:
        if frame_type in (5, 7):  # ACK, DRAIN
            return
        if frame_type == 6:  # ERROR
            state.active = None
            return
        if frame_type == 1:  # OPEN
            meta = json.loads(body.decode("utf-8"))
            if not isinstance(meta, dict) or meta.get("mode") != mode:
                raise ValueError("invalid OPEN")
            state.active = _WireItem(item_id=item_id, mode=mode)
            return

        item = state.active
        if item is None or item.item_id != item_id or item.mode != mode:
            return

        sender = "laptop" if state.direction == "c2s" else "phone"

        if mode in (1, 2):
            if frame_type == 2:
                item.meta_seen = True
            elif frame_type == 3 and item.meta_seen and chunk_index == item.chunks:
                item.chunks += 1
                item.data_bytes += body_len
            elif frame_type == 4 and item.meta_seen:
                state.active = None
                self.on_observation(
                    {
                        "kind": "encrypted",
                        "msg_id": item_id,
                        "sender": sender,
                        "wire_mode": MODE_NAMES[mode],
                        "data_bytes": item.data_bytes,
                        "chunks": item.chunks,
                        "timestamp": utc_now(),
                    }
                )
            return

        # Visible modes: 0 (PLAINTEXT) and 3 (HMACSHA256)
        if frame_type == 2:  # META
            meta = json.loads(body.decode("utf-8"))
            item.kind = str(meta.get("kind") or "")
            item.expected_size = int(meta.get("size") or 0)
            item.meta_seen = True
            return

        if frame_type == 3 and item.meta_seen and chunk_index == item.chunks:  # DATA
            item.chunks += 1
            item.data_bytes += len(body)
            if item.kind == "text":
                item.sha.update(body)
                remaining = MAX_TRANSLATE_TEXT_BYTES - len(item.text_buf)
                if remaining > 0:
                    item.text_buf.extend(body[:remaining])
                if len(body) > remaining:
                    item.truncated = True
            return

        if frame_type == 4 and item.meta_seen:  # END
            state.active = None
            if item.kind != "text":
                return
            end_obj = json.loads(body.decode("utf-8"))
            if (
                end_obj.get("bytes") != item.data_bytes
                or end_obj.get("chunks") != item.chunks
                or end_obj.get("sha256") != item.sha.hexdigest()
            ):
                return
            text_val = item.text_buf.decode("utf-8", errors="replace")
            if item.truncated:
                text_val += " …"
            self.on_observation(
                {
                    "kind": "visible_text",
                    "msg_id": item_id,
                    "sender": sender,
                    "wire_mode": MODE_NAMES[mode],
                    "text": text_val,
                    "timestamp": utc_now(),
                }
            )


class TranslationHub:
    """
    Manages history, deduplication, optional atomic JSON export (/run/ulab-relay/translations.json),
    and Server-Sent Events (SSE) live subscribers for the Pi touchscreen/browser UI.
    """

    def __init__(
        self,
        *,
        service: TranslatorService | None = None,
        guard: EchoLoopGuard | None = None,
        history_limit: int = 100,
        export_path: Path | None = None,
    ) -> None:
        self.service = service or TranslatorService()
        self.guard = guard or EchoLoopGuard()
        self.export_path = export_path
        self._lock = threading.Lock()
        self._history: deque[dict[str, Any]] = deque(maxlen=max(20, history_limit))
        self._subscribers: set[queue.Queue[dict[str, Any]]] = set()
        self.total_translated: int = 0
        self.total_encrypted_observed: int = 0
        self.total_errors: int = 0

    def subscribe(self) -> queue.Queue[dict[str, Any]]:
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=64)
        with self._lock:
            self._subscribers.add(q)
        return q

    def unsubscribe(self, q: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            self._subscribers.discard(q)

    def _notify_and_export(self, record: dict[str, Any]) -> None:
        with self._lock:
            self._history.append(record)
            dead: list[queue.Queue[dict[str, Any]]] = []
            for sub in self._subscribers:
                try:
                    sub.put_nowait(record)
                except queue.Full:
                    dead.append(sub)
            for d in dead:
                self._subscribers.discard(d)
            snapshot_items = list(self._history)

        if self.export_path is not None:
            try:
                tmp = self.export_path.with_suffix(".tmp")
                tmp.write_text(
                    json.dumps({"updated_utc": utc_now(), "items": snapshot_items}, ensure_ascii=False) + "\n",
                    encoding="utf-8",
                )
                tmp.chmod(0o644)
                os.replace(tmp, self.export_path)
            except OSError:
                pass

    def ingest_relay_file(self, path: Path) -> int:
        """Import newly observed ULAB wire records from relay's translations.json without re-looping."""
        if not path.is_file():
            return 0
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return 0
        items = payload.get("items") if isinstance(payload, dict) else None
        if not isinstance(items, list):
            return 0
        added = 0
        for rec in items:
            if not isinstance(rec, dict):
                continue
            mid = str(rec.get("msg_id") or "").strip()
            if not mid or self.guard.has_seen(mid):
                continue
            self.guard.commit(mid, rec)
            with self._lock:
                if rec.get("status") == "encrypted":
                    self.total_encrypted_observed += 1
                else:
                    self.total_translated += 1
                    if rec.get("status") == "error":
                        self.total_errors += 1
            self._notify_and_export(rec)
            added += 1
        return added

    def record_encrypted_wire_item(
        self,
        *,
        msg_id: str,
        sender: str,
        wire_mode: str,
        data_bytes: int,
        timestamp: str | None = None,
    ) -> dict[str, Any] | None:
        if self.guard.has_seen(msg_id):
            return None
        record = {
            "msg_id": msg_id,
            "sender": sender,
            "recipient": peer_of(sender),
            "source_lang": "encrypted",
            "target_lang": "encrypted",
            "detected_lang": "encrypted",
            "text": f"[암호화된 ULAB 데이터 · {data_bytes} B]",
            "translated_text": f"[{wire_mode} 종단 간 암호화됨 — 중계기에서 원문 판독 및 번역 불가]",
            "timestamp": timestamp or utc_now(),
            "latency_ms": 0.0,
            "provider": "wire_encrypted",
            "wire_mode": wire_mode,
            "status": "encrypted",
            "error": None,
            "is_translated": True,
            "duplicate_blocked": False,
            "event": "translated_message",
        }
        self.guard.commit(msg_id, record)
        with self._lock:
            self.total_encrypted_observed += 1
        self._notify_and_export(record)
        return record

    def submit_sync(
        self,
        payload: dict[str, Any],
        *,
        bound_role: str = "dashboard",
        wire_mode: str = "DIRECT",
    ) -> tuple[bool, dict[str, Any]]:
        allowed, reason_or_id, cached = self.guard.inspect_and_claim(payload, bound_role=bound_role)
        if not allowed:
            if cached is not None:
                dup = dict(cached)
                dup["duplicate_blocked"] = True
                return False, dup
            raise ValueError(f"echo_or_duplicate_blocked:{reason_or_id}")

        text_val = str(payload.get("text") or "")
        if not text_val.strip():
            self.guard.release(reason_or_id)
            raise ValueError("empty_text")

        sender = (
            bound_role
            if bound_role in ("laptop", "phone") and not payload.get("sender")
            else str(payload.get("sender")).strip().lower()
        )
        src_lang = str(payload.get("source_lang") or "auto").strip() or "auto"
        dst_lang = str(payload.get("target_lang") or "auto").strip() or "auto"
        ts = str(payload.get("timestamp") or "").strip() or utc_now()

        try:
            res = self.service.translate_sync(
                text_val,
                sender=sender,
                source_lang=src_lang,
                target_lang=dst_lang,
            )
            record = {
                "msg_id": reason_or_id,
                "sender": sender,
                "recipient": peer_of(sender),
                "source_lang": res.source_lang,
                "target_lang": res.target_lang,
                "detected_lang": res.detected_lang,
                "text": text_val,
                "translated_text": res.translated_text,
                "timestamp": ts,
                "latency_ms": res.latency_ms,
                "provider": res.provider,
                "wire_mode": str(payload.get("wire_mode") or wire_mode),
                "status": res.status,
                "error": res.error,
                "is_translated": True,
                "duplicate_blocked": False,
                "event": "translated_message",
            }
            self.guard.commit(reason_or_id, record)
            with self._lock:
                self.total_translated += 1
                if res.status == "error":
                    self.total_errors += 1
            self._notify_and_export(record)
            return True, record
        except Exception:
            self.guard.release(reason_or_id)
            raise

    async def submit_async(
        self,
        payload: dict[str, Any],
        *,
        bound_role: str = "dashboard",
        wire_mode: str = "DIRECT",
    ) -> tuple[bool, dict[str, Any]]:
        return await asyncio.to_thread(
            self.submit_sync,
            payload,
            bound_role=bound_role,
            wire_mode=wire_mode,
        )

    def clear_history(self) -> None:
        with self._lock:
            self._history.clear()

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            items = list(self._history)
            stats = {
                "total_translated": self.total_translated,
                "total_encrypted_observed": self.total_encrypted_observed,
                "total_errors": self.total_errors,
                "history_count": len(items),
            }
        return {
            "items": items,
            "stats": stats,
            "loop_guard": self.guard.stats(),
            "config": self.service.config.to_public_dict(),
        }
