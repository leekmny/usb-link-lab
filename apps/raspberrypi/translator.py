#!/usr/bin/env python3
"""Passive ULAB v1 wire observer, echo-loop guard, and opt-in translator for Pi 5."""
from __future__ import annotations

import asyncio
from collections import OrderedDict, deque
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import queue
import re
import secrets
import socket
import struct
import threading
import time
from typing import Any, Callable
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import uuid

try:
    import grp
except ImportError:  # Windows
    grp = None  # type: ignore[assignment]

MODE_NAMES: dict[int, str] = {
    0: "PLAINTEXT",
    1: "AES256GCM",
    2: "CHACHA20POLY1305",
    3: "HMACSHA256",
}

ALLOWED_PROVIDERS: tuple[str, ...] = (
    "offline",
    "google_free",
    "mymemory",
    "openai",
    "deepl",
    "google",
)
EXTERNAL_PROVIDERS: frozenset[str] = frozenset(p for p in ALLOWED_PROVIDERS if p != "offline")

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

CHUNK_SIZE = 65_536
MAX_JSON_SIZE = 4_096
MAX_TEXT_SIZE = 1_048_576
MAX_FILE_SIZE = 1_073_741_824
MAX_RECORD_LEN = 1_048_576
MAX_SEQUENCE = (1 << 32) - 1
MAX_BODY_BYTES = 1 << 32
MAX_ITEM_IDS = 4_096
UINT64_MAX = (1 << 64) - 1
ZERO_ID_HEX = "00" * 16
TEXT_MEDIA_TYPE = "text/plain; charset=utf-8"
LOWERCASE_SHA256 = re.compile(r"[0-9a-f]{64}")
LANG_CODE_RE = re.compile(r"^[a-z]{2,8}$")
WINDOWS_DEVICE_RE = re.compile(r"CON(?:IN\$|OUT\$)?|PRN|AUX|NUL|(?:COM|LPT)[1-9¹²³]", re.ASCII | re.IGNORECASE)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def peer_of(sender: str) -> str:
    return "phone" if sender == "laptop" else "laptop"


def resolve_operator_gid() -> int | None:
    """Resolve optional private desktop operator group GID on Raspberry Pi OS."""
    if grp is None:
        return None
    group_name = os.environ.get("ULAB_OPERATOR_GROUP", "").strip()
    if not group_name:
        return None
    try:
        return int(grp.getgrnam(group_name).gr_gid)
    except (KeyError, ValueError, OSError):
        return None


def ensure_private_dir(directory: Path, operator_gid: int | None = None) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    gid = resolve_operator_gid() if operator_gid is None else operator_gid
    with suppress(OSError):
        if directory.name in ("private", "translator"):
            os.chmod(directory, 0o750 if gid is not None else 0o700)
            if gid is not None and hasattr(os, "chown"):
                os.chown(directory, -1, gid)


def apply_private_permissions(path: Path, *, is_socket: bool = False, operator_gid: int | None = None) -> None:
    gid = resolve_operator_gid() if operator_gid is None else operator_gid
    mode = (0o660 if is_socket else 0o640) if gid is not None else 0o600
    with suppress(OSError):
        os.chmod(path, mode)
    if gid is not None and hasattr(os, "chown"):
        with suppress(OSError):
            os.chown(path, -1, gid)


def truncate_utf8_clean(text: str, max_bytes: int) -> tuple[str, bool]:
    """Truncate a valid Unicode string to at most max_bytes UTF-8 bytes without splitting codepoints."""
    if max_bytes <= 0:
        return ("", bool(text))
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text, False
    cut = max_bytes
    while cut > 0 and (encoded[cut] & 0xC0) == 0x80:
        cut -= 1
    return encoded[:cut].decode("utf-8"), True


def load_env_file(path: Path | None = None) -> None:
    """Fault-tolerant stdlib .env loader."""
    env_override = os.environ.get("ULAB_TRANSLATOR_ENV", "").strip()
    candidates = [path] if path else [
        Path(env_override) if env_override else None,
        Path("/etc/ulab/translator.env"),
    ]
    for candidate in candidates:
        if not candidate:
            continue
        try:
            if not candidate.is_file():
                continue
            for raw_line in candidate.read_text(encoding="utf-8").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                key = key.strip()
                val = val.strip().strip("'\"")
                if key and key not in os.environ:
                    os.environ[key] = val
        except (OSError, UnicodeError):
            continue


def default_auto_rules() -> dict[str, str]:
    return {"ko": "en", "en": "ko", "ja": "ko", "zh": "ko", "default": "ko"}


def parse_auto_rules(raw: str, warnings: list[str] | None = None) -> dict[str, str]:
    rules = default_auto_rules()
    if not raw or not raw.strip():
        return rules
    for item in raw.split(","):
        token = item.strip()
        if not token:
            continue
        sep = "->" if "->" in token else ":"
        if sep not in token:
            if warnings is not None:
                warnings.append("ignored malformed AUTO_LANG_RULES entry")
            continue
        src, dst = token.split(sep, 1)
        src_clean = "default" if src.strip() == "*" else src.strip().lower()
        dst_clean = dst.strip().lower()
        valid_src = src_clean == "default" or bool(LANG_CODE_RE.fullmatch(src_clean))
        valid_dst = bool(LANG_CODE_RE.fullmatch(dst_clean))
        if valid_src and valid_dst:
            rules[src_clean] = dst_clean
        elif warnings is not None:
            warnings.append("ignored invalid language code in AUTO_LANG_RULES")
    return rules


def format_auto_rules(rules: dict[str, str]) -> str:
    return ",".join(f"{k}:{v}" for k, v in rules.items())


def normalize_provider(raw: Any, warnings: list[str] | None = None) -> str:
    val = str(raw if raw is not None else "").strip().lower()
    if not val:
        return "offline"
    if val in ALLOWED_PROVIDERS:
        return val
    if warnings is not None:
        warnings.append("unsupported TRANSLATOR_PROVIDER; falling back to offline")
    return "offline"


def normalize_target_override(raw: Any, field_name: str, warnings: list[str] | None = None) -> str:
    val = str(raw if raw is not None else "auto").strip().lower() or "auto"
    if val == "auto" or LANG_CODE_RE.fullmatch(val):
        return val
    if warnings is not None:
        warnings.append(f"invalid {field_name}; falling back to auto")
    return "auto"


def parse_safe_timeout(raw: Any, default: float = 3.5, warnings: list[str] | None = None) -> float:
    if raw is None or str(raw).strip() == "":
        return default
    try:
        val = float(str(raw).strip())
        if not math.isfinite(val) or not (0.2 <= val <= 60.0):
            raise ValueError("timeout out of bounds")
        return val
    except (ValueError, TypeError):
        if warnings is not None:
            warnings.append(f"invalid TRANSLATE_TIMEOUT_SEC; falling back to {default}s")
        return default


def parse_safe_preview_limit(raw: Any, default: int = MAX_TEXT_SIZE, warnings: list[str] | None = None) -> int:
    if raw is None or str(raw).strip() == "":
        return default
    try:
        val = int(str(raw).strip())
        if not (16 <= val <= MAX_TEXT_SIZE):
            raise ValueError("preview limit out of bounds")
        return val
    except (ValueError, TypeError):
        if warnings is not None:
            warnings.append("invalid ULAB_PREVIEW_MAX_BYTES; using 1048576")
        return default


def detect_language(text: str) -> str:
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
    """Zero-network deterministic offline translator. Never performs network I/O."""

    KO_TO_EN_PHRASES: dict[str, str] = {
        "안녕하세요": "Hello",
        "안녕": "Hi",
        "안녕, usb": "Hello, USB",
        "반갑습니다": "Nice to meet you",
        "만나서 반갑습니다": "Nice to meet you",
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
        "確認しました": "확인했습니다",
        "少々お待ちください": "잠시만 기다려 주세요",
        "テストメッセージです": "테스트 메시지입니다",
        "接続しました": "연결되었습니다",
        "準備できました": "준비되었습니다",
        "よろしくお願いします": "잘 부탁드립니다",
    }

    KO_TO_JA_PHRASES: dict[str, str] = {
        "안녕하세요": "こんにちは",
        "좋은 아침입니다": "おはようございます",
        "감사합니다": "ありがとうございます",
        "고맙습니다": "ありがとうございます",
        "고마워요": "ありがとう",
        "죄송합니다": "すみません",
        "네": "はい",
        "아니요": "いいえ",
        "알겠습니다": "わかりました",
        "확인했습니다": "確認しました",
        "잠시만 기다려 주세요": "少々お待ちください",
        "테스트 메시지입니다": "テストメッセージです",
        "연결되었습니다": "接続しました",
        "준비되었습니다": "準備できました",
        "잘 부탁드립니다": "よろしくお願いします",
    }

    EN_TO_JA_PHRASES: dict[str, str] = {
        "hello": "こんにちは",
        "hi": "こんにちは",
        "good morning": "おはようございます",
        "thank you": "ありがとうございます",
        "thanks": "ありがとう",
        "sorry": "すみません",
        "i am sorry": "すみません",
        "yes": "はい",
        "no": "いいえ",
        "ok": "わかりました",
        "okay": "わかりました",
        "confirmed": "確認しました",
        "understood": "わかりました",
        "please wait": "少々お待ちください",
        "please wait a moment": "少々お待ちください",
        "connected": "接続しました",
        "this is a test message": "テストメッセージです",
        "test message": "テストメッセージです",
        "ready": "準備できました",
    }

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

        if pair == ("en", "ja"):
            norm = re.sub(r"\s+", " ", core.lower())
            if norm in cls.EN_TO_JA_PHRASES:
                return cls.EN_TO_JA_PHRASES[norm] + ("？" if "?" in punct else ("！" if "!" in punct else ""))
            ko_mid = cls.translate(core, "en", "ko")
            if not ko_mid.startswith("["):
                ja_out = cls.translate(ko_mid, "ko", "ja")
                if not ja_out.startswith("["):
                    return ja_out + punct
            return f"[EN→JA 오프라인] {stripped}"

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
            out = norm
            for ko, jp in sorted(cls.KO_TO_JA_PHRASES.items(), key=lambda kv: len(kv[0]), reverse=True):
                out = out.replace(ko, jp)
            if out != norm:
                return out + punct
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
    timeout_sec: float = 3.5
    allow_offline_fallback: bool = True
    auto_lang_rules: dict[str, str] = field(default_factory=default_auto_rules)
    laptop_default_target_lang: str = "auto"
    phone_default_target_lang: str = "auto"
    preview_max_bytes: int = MAX_TEXT_SIZE
    openai_api_key: str = ""
    openai_model: str = "gpt-4o-mini"
    openai_base_url: str = "https://api.openai.com/v1"
    deepl_api_key: str = ""
    deepl_api_url: str = "https://api-free.deepl.com/v2/translate"
    google_api_key: str = ""
    warnings: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.provider = normalize_provider(self.provider, self.warnings)
        self.timeout_sec = parse_safe_timeout(self.timeout_sec, 3.5, self.warnings)
        self.laptop_default_target_lang = normalize_target_override(
            self.laptop_default_target_lang, "LAPTOP_DEFAULT_TARGET_LANG", self.warnings
        )
        self.phone_default_target_lang = normalize_target_override(
            self.phone_default_target_lang, "PHONE_DEFAULT_TARGET_LANG", self.warnings
        )
        self.preview_max_bytes = parse_safe_preview_limit(self.preview_max_bytes, MAX_TEXT_SIZE, self.warnings)

    @classmethod
    def from_env(cls) -> "TranslationConfig":
        load_env_file()
        warnings: list[str] = []
        provider = normalize_provider(os.environ.get("TRANSLATOR_PROVIDER", "offline"), warnings)
        timeout = parse_safe_timeout(os.environ.get("TRANSLATE_TIMEOUT_SEC"), 3.5, warnings)
        raw_fb = os.environ.get("ALLOW_OFFLINE_FALLBACK", "true").strip().lower()
        allow_fb = raw_fb not in ("0", "false", "no", "off")
        rules = parse_auto_rules(
            os.environ.get("AUTO_LANG_RULES", "ko:en,en:ko,ja:ko,zh:ko,default:ko"),
            warnings,
        )
        laptop_dst = normalize_target_override(
            os.environ.get("LAPTOP_DEFAULT_TARGET_LANG", "auto"),
            "LAPTOP_DEFAULT_TARGET_LANG",
            warnings,
        )
        phone_dst = normalize_target_override(
            os.environ.get("PHONE_DEFAULT_TARGET_LANG", "auto"),
            "PHONE_DEFAULT_TARGET_LANG",
            warnings,
        )
        preview_max = parse_safe_preview_limit(os.environ.get("ULAB_PREVIEW_MAX_BYTES"), MAX_TEXT_SIZE, warnings)
        return cls(
            provider=provider,
            timeout_sec=timeout,
            allow_offline_fallback=allow_fb,
            auto_lang_rules=rules,
            laptop_default_target_lang=laptop_dst,
            phone_default_target_lang=phone_dst,
            preview_max_bytes=preview_max,
            openai_api_key=os.environ.get("OPENAI_API_KEY", "").strip(),
            openai_model=os.environ.get("OPENAI_MODEL", "gpt-4o-mini").strip() or "gpt-4o-mini",
            openai_base_url=os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1").strip().rstrip("/"),
            deepl_api_key=os.environ.get("DEEPL_API_KEY", "").strip(),
            deepl_api_url=os.environ.get("DEEPL_API_URL", "https://api-free.deepl.com/v2/translate").strip(),
            google_api_key=os.environ.get("GOOGLE_TRANSLATE_API_KEY", "").strip(),
            warnings=warnings,
        )

    def to_public_dict(self) -> dict[str, Any]:
        external = self.provider in EXTERNAL_PROVIDERS
        return {
            "provider": self.provider,
            "allowed_providers": list(ALLOWED_PROVIDERS),
            "external_transmission": external,
            "transmission_scope": (
                "평문(Mode 0)·HMAC(Mode 3) 패시브 관측 텍스트 원문과 대시보드 테스트 입력 원문이 외부 번역 서버로 전송됩니다."
                if external
                else "오프라인 로컬 전용 (외부 네트워크 전송 없음)"
            ),
            "timeout_sec": self.timeout_sec,
            "allow_offline_fallback": self.allow_offline_fallback,
            "preview_max_bytes": self.preview_max_bytes,
            "auto_lang_rules": dict(self.auto_lang_rules),
            "auto_lang_rules_str": format_auto_rules(self.auto_lang_rules),
            "laptop_default_target_lang": self.laptop_default_target_lang,
            "phone_default_target_lang": self.phone_default_target_lang,
            "warnings": list(self.warnings),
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
    # True when the selected provider only received (and translated) a prefix of the text.
    partial: bool = False
    translated_input_bytes: int | None = None


# Per-request input caps of the keyless web endpoints. Text beyond the cap is not sent and
# not translated; results are flagged as partial instead of silently dropping the tail.
GOOGLE_FREE_MAX_INPUT_BYTES = 4000
MYMEMORY_MAX_INPUT_BYTES = 500  # https://mymemory.translated.net/doc/spec.php (q, UTF-8)


class TranslatorService:
    """Stdlib-only multi-backend translator. Default provider 'offline' performs zero network calls."""

    def __init__(self, config: TranslationConfig | None = None) -> None:
        self.config = config or TranslationConfig.from_env()
        self._lock = threading.Lock()
        self.custom_hook: Callable[[str, str, str], str] | None = None

    def update_rules(
        self, payload: dict[str, Any], *, require_consent_for_external: bool = False, replace_rules: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            warnings: list[str] = []
            if "provider" in payload and payload["provider"] is not None:
                requested = str(payload["provider"]).strip().lower()
                next_provider = normalize_provider(requested, warnings)
                if require_consent_for_external and next_provider in EXTERNAL_PROVIDERS:
                    if payload.get("external_consent") is not True:
                        raise ValueError("외부 번역 제공자를 사용하려면 원문 외부 전송 동의가 필요합니다.")
                self.config.provider = next_provider

            rules = payload.get("auto_lang_rules")
            if isinstance(rules, str):
                self.config.auto_lang_rules = parse_auto_rules(rules, warnings)
            elif isinstance(rules, dict):
                # Dashboard edits can be patches, but a full relay snapshot also conveys deletions.
                merged = {} if replace_rules else dict(self.config.auto_lang_rules)
                for k, v in rules.items():
                    sk = "default" if str(k).strip() == "*" else str(k).strip().lower()
                    sv = str(v).strip().lower()
                    if (sk == "default" or LANG_CODE_RE.fullmatch(sk)) and LANG_CODE_RE.fullmatch(sv):
                        merged[sk] = sv
                    else:
                        warnings.append("ignored invalid language code in auto_lang_rules")
                self.config.auto_lang_rules = merged

            for key in ("laptop_default_target_lang", "phone_default_target_lang"):
                if payload.get(key) is not None:
                    setattr(
                        self.config,
                        key,
                        normalize_target_override(payload[key], key.upper(), warnings),
                    )

            self.config.warnings = warnings
            return self.config.to_public_dict()

    def apply_config_snapshot(self, cfg: dict[str, Any]) -> None:
        if not isinstance(cfg, dict):
            return
        self.update_rules(
            {
                "provider": cfg.get("provider"),
                "auto_lang_rules": cfg.get("auto_lang_rules", cfg.get("auto_lang_rules_str")),
                "laptop_default_target_lang": cfg.get("laptop_default_target_lang"),
                "phone_default_target_lang": cfg.get("phone_default_target_lang"),
            },
            require_consent_for_external=False,
            replace_rules=True,
        )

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
        expected_provider: str | None = None,
    ) -> TranslationResult:
        t0 = time.perf_counter()
        resolved_src, resolved_dst, detected = self.resolve_languages(text, sender, source_lang, target_lang)
        with self._lock:
            provider = normalize_provider(self.config.provider)
            allow_fallback = self.config.allow_offline_fallback
        if expected_provider is not None and expected_provider != provider:
            raise ValueError("번역 백엔드가 변경되었습니다. 현재 설정을 확인하세요.")

        if not text or not text.strip():
            return TranslationResult(
                resolved_src, resolved_dst, detected, text, "passthrough",
                round((time.perf_counter() - t0) * 1000, 2), "ok",
            )
        if resolved_src == resolved_dst and self.custom_hook is None:
            return TranslationResult(
                resolved_src, resolved_dst, detected, text, "same_lang",
                round((time.perf_counter() - t0) * 1000, 2), "ok",
            )

        try:
            if self.custom_hook is not None:
                out = self.custom_hook(text, resolved_src, resolved_dst)
                return TranslationResult(
                    resolved_src, resolved_dst, detected, out, "custom_hook",
                    round((time.perf_counter() - t0) * 1000, 2), "ok",
                )
            out, used, sent_bytes = self._dispatch(text, resolved_src, resolved_dst, provider, allow_fallback)
            total_bytes = len(text.encode("utf-8"))
            partial = sent_bytes is not None and sent_bytes < total_bytes
            return TranslationResult(
                resolved_src, resolved_dst, detected, out, used,
                round((time.perf_counter() - t0) * 1000, 2), "ok",
                partial=partial,
                translated_input_bytes=sent_bytes if partial else None,
            )
        except Exception as exc:
            return TranslationResult(
                resolved_src, resolved_dst, detected, text, provider,
                round((time.perf_counter() - t0) * 1000, 2), "error",
                f"{type(exc).__name__}: {exc}",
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

    def _dispatch(self, text: str, src: str, dst: str, mode: str, allow_fb: bool) -> tuple[str, str, int | None]:
        """
        Send text ONLY to the single provider the operator selected (and consented to).
        There is no cross-provider fallback between external services; the only fallback
        is the local offline dictionary, which performs no network I/O.
        Returns (translated_text, provider_used, input_bytes_sent_or_None_if_full).
        """
        if mode == "offline":
            return OfflineDictionaryTranslator.translate(text, src, dst), "offline", None
        if mode == "openai":
            return self._call_openai(text, src, dst), "openai", None
        if mode == "deepl":
            return self._call_deepl(text, src, dst), "deepl", None
        if mode == "google":
            return self._call_google_cloud(text, src, dst), "google", None
        if mode in ("mymemory", "google_free"):
            call = self._call_mymemory if mode == "mymemory" else self._call_google_free
            try:
                out, sent = call(text, src, dst)
                return out, mode, sent
            except Exception:
                if allow_fb:
                    return OfflineDictionaryTranslator.translate(text, src, dst), "offline", None
                raise

        return OfflineDictionaryTranslator.translate(text, src, dst), "offline", None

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

    def _call_mymemory(self, text: str, src: str, dst: str) -> tuple[str, int]:
        sample, _ = truncate_utf8_clean(text, MYMEMORY_MAX_INPUT_BYTES)
        qs = urllib.parse.urlencode({"q": sample, "langpair": f"{src}|{dst}"})
        payload = self._http_json(
            f"https://api.mymemory.translated.net/get?{qs}",
            timeout=min(3.0, self.config.timeout_sec),
        )
        if not isinstance(payload, dict) or int(payload.get("responseStatus") or 0) != 200:
            raise ValueError("mymemory error status")
        result = str((payload.get("responseData") or {}).get("translatedText") or "").strip()
        if not result or result.upper().startswith("MYMEMORY WARNING"):
            raise ValueError("empty or rate-limited mymemory result")
        return result, len(sample.encode("utf-8"))

    def _call_google_free(self, text: str, src: str, dst: str) -> tuple[str, int]:
        sample, _ = truncate_utf8_clean(text, GOOGLE_FREE_MAX_INPUT_BYTES)
        qs = urllib.parse.urlencode({"client": "gtx", "sl": src, "tl": dst, "dt": "t", "q": sample})
        payload = self._http_json(
            f"https://translate.googleapis.com/translate_a/single?{qs}",
            timeout=min(2.5, self.config.timeout_sec),
        )
        if not isinstance(payload, list) or not payload or not isinstance(payload[0], list):
            raise ValueError("unexpected google_free payload")
        result = "".join(seg[0] for seg in payload[0] if isinstance(seg, list) and seg and isinstance(seg[0], str)).strip()
        if not result:
            raise ValueError("empty google_free result")
        return result, len(sample.encode("utf-8"))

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
    """Thread-safe msg_id LRU+TTL cache with plaintext scrubbing tombstones on clear."""

    def __init__(self, max_size: int = 2048, ttl_sec: float = 3600.0) -> None:
        self.max_size = max(128, max_size)
        self.ttl_sec = max(10.0, ttl_sec)
        self._lock = threading.Lock()
        # Value is (monotonic_ts, dict_or_None_if_tombstoned)
        self._completed: OrderedDict[str, tuple[float, dict[str, Any] | None]] = OrderedDict()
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
            if ev in ("translated_message", "loop_blocked", "system", "pong", "cleared", "resync"):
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
            sender = (
                bound_role
                if (raw_sender is None and bound_role in ("laptop", "phone"))
                else str(raw_sender or "").strip().lower()
            )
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
                return False, "duplicate_msg_id", (dict(record) if record is not None else None)
            if msg_id in self._in_flight:
                self._block("inflight_duplicate_msg_id")
                return False, "inflight_duplicate_msg_id", None

            self._in_flight.add(msg_id)
            return True, msg_id, None

    def has_seen(self, msg_id: str) -> bool:
        with self._lock:
            return msg_id in self._completed or msg_id in self._in_flight

    def commit(self, msg_id: str, record: dict[str, Any] | None) -> None:
        with self._lock:
            self._in_flight.discard(msg_id)
            self._completed[msg_id] = (time.monotonic(), dict(record) if record is not None else None)
            self._completed.move_to_end(msg_id)
            while len(self._completed) > self.max_size:
                self._completed.popitem(last=False)

    def scrub_plaintext(self, extra_ids: list[str] | None = None) -> None:
        """Replace all cached message payloads with empty tombstones so deleted text never lingers in RAM."""
        now = time.monotonic()
        with self._lock:
            for mid in list(self._completed.keys()):
                ts, _ = self._completed[mid]
                self._completed[mid] = (ts, None)
            for mid in extra_ids or []:
                if mid:
                    self._completed[mid] = (now, None)
                    self._completed.move_to_end(mid)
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


def _assert_scalar_str(value: str) -> None:
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
        raise ValueError("invalid Unicode surrogate")


def _strict_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        _assert_scalar_str(key)
        if key in result:
            raise ValueError("duplicate JSON member")
        if isinstance(value, str):
            _assert_scalar_str(value)
        elif type(value) is not int:
            raise ValueError("JSON member must be string or unsigned integer")
        result[key] = value
    return result


def _strict_json_uint(token: str) -> int:
    if not re.fullmatch(r"0|[1-9][0-9]{0,19}", token):
        raise ValueError("invalid unsigned JSON integer")
    val = int(token)
    if val > UINT64_MAX:
        raise ValueError("unsigned JSON integer overflow")
    return val


def _reject_json_float(_token: str) -> int:
    raise ValueError("fractional, exponent, or non-finite JSON number rejected")


def _validate_safe_filename(name: str) -> None:
    raw = name.encode("utf-8")
    if not (1 <= len(raw) <= 255) or name in (".", ".."):
        raise ValueError("invalid filename length")
    if name.endswith((" ", ".")) or WINDOWS_DEVICE_RE.fullmatch(name.split(".", 1)[0].rstrip(" ")):
        raise ValueError("unsafe filename")
    if any(ch in '<>:"/\\|?*' or unicodedata.category(ch) == "Cc" for ch in name):
        raise ValueError("unsafe filename characters")


def decode_ulab_json(raw: bytes, expected_types: dict[str, type]) -> dict[str, Any]:
    if len(raw) > MAX_JSON_SIZE or raw.startswith(b"\xef\xbb\xbf"):
        raise ValueError("invalid JSON length or BOM")
    text = raw.decode("utf-8")
    body = json.loads(
        text,
        object_pairs_hook=_strict_json_object,
        parse_int=_strict_json_uint,
        parse_float=_reject_json_float,
        parse_constant=_reject_json_float,
    )
    if not isinstance(body, dict) or body.keys() != expected_types.keys():
        raise ValueError("unexpected JSON schema")
    if any(type(body[k]) is not t for k, t in expected_types.items()):
        raise ValueError("unexpected JSON member types")
    return body


@dataclass
class _WireItem:
    item_id: str
    mode: int
    kind: str | None = None
    expected_size: int | None = None
    meta_seen: bool = False
    chunks: int = 0
    data_bytes: int = 0
    sha: Any = field(default_factory=hashlib.sha256)
    text_buf: bytearray = field(default_factory=bytearray)


@dataclass
class _DirectionState:
    direction: str
    buf: bytearray = field(default_factory=bytearray)
    app_phase: bool = False
    ch_seen: bool = False
    opaque: bool = False
    next_seq: int = 0
    cumulative_body_bytes: int = 0
    seen_ids: set[str] = field(default_factory=set)
    active: _WireItem | None = None


class UlabStreamTap:
    """
    Passive, strict ULAB v1 wire observer for Relay.pump().
    Enforces ULAB v1 header/sequence/META/DATA/END rules without delaying wire bytes.
    """

    def __init__(
        self,
        on_observation: Callable[[dict[str, Any]], None],
        *,
        preview_max_bytes: int = MAX_TEXT_SIZE,
    ) -> None:
        self.on_observation = on_observation
        self.preview_max_bytes = max(16, min(MAX_TEXT_SIZE, preview_max_bytes))
        self._dirs: dict[str, _DirectionState] = {
            "c2s": _DirectionState("c2s"),
            "s2c": _DirectionState("s2c"),
        }

    def feed(self, direction: str, data: bytes) -> None:
        state = self._dirs.get(direction)
        if state is None or state.opaque or not data:
            return
        state.buf.extend(data)
        if len(state.buf) > MAX_RECORD_LEN + 256:
            self._invalidate(state)
            return
        try:
            self._drain(state)
        except Exception:
            self._invalidate(state)

    @staticmethod
    def _invalidate(state: _DirectionState) -> None:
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
                    self._invalidate(state)
                    return
                if len(buf) < 9:
                    return
                magic = bytes(buf[:8])
                typ = buf[8]
                if magic == b"ULABP001":
                    if len(buf) < 11:
                        return
                    plen = struct.unpack(">H", buf[9:11])[0]
                    expected_dir = "c2s" if (typ % 2 == 1) else "s2c"
                    if (
                        typ < 1
                        or typ > 6
                        or state.direction != expected_dir
                        or (typ <= 4 and not (1 <= plen <= 512))
                        or (typ >= 5 and plen != 32)
                    ):
                        self._invalidate(state)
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
                self._invalidate(state)
                return

            if len(buf) < 4:
                return
            length = struct.unpack(">I", buf[:4])[0]
            if length < 72 or length > MAX_RECORD_LEN:
                self._invalidate(state)
                return
            if len(buf) < 44:
                return

            version = buf[4]
            frame_type = buf[5]
            mode = buf[6]
            flags = buf[7]
            seq = struct.unpack(">Q", buf[8:16])[0]
            item_id = bytes(buf[16:32]).hex()
            chunk_index = struct.unpack(">Q", buf[32:40])[0]
            body_len = struct.unpack(">I", buf[40:44])[0]
            control = frame_type == 1 or frame_type >= 5
            overhead = 32 if (control or mode == 3) else (0 if mode == 0 else 16)
            zero_item = item_id == ZERO_ID_HEX

            if (
                version != 1
                or frame_type not in (1, 2, 3, 4, 5, 6, 7)
                or mode not in MODE_NAMES
                or flags != 0
                or seq != state.next_seq
                or seq > MAX_SEQUENCE
                or (zero_item != (frame_type in (6, 7)))
                or (frame_type in (6, 7) and mode != 0)
                or ((control or frame_type == 2) and chunk_index != 0)
                or (frame_type == 3 and not (1 <= body_len <= CHUNK_SIZE))
                or (frame_type != 3 and body_len > MAX_JSON_SIZE)
                or length != 72 + body_len + overhead
            ):
                self._invalidate(state)
                return

            if len(buf) < 4 + length:
                return

            state.cumulative_body_bytes += body_len
            if state.cumulative_body_bytes > MAX_BODY_BYTES:
                self._invalidate(state)
                return
            state.next_seq += 1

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
        if frame_type == 5:  # ACK (always control-authenticated plaintext JSON)
            ack = decode_ulab_json(body, {"stage": str})
            if ack["stage"] not in ("ready", "complete"):
                raise ValueError("invalid ACK stage")
            return

        if frame_type == 7:  # DRAIN
            drain = decode_ulab_json(body, {"stage": str})
            if drain["stage"] not in ("request", "ready"):
                raise ValueError("invalid DRAIN stage")
            return

        if frame_type == 6:  # ERROR closes session observation
            err = decode_ulab_json(body, {"code": str})
            if err["code"] != "protocol_error":
                raise ValueError("invalid ERROR code")
            self._invalidate(state)
            return

        if frame_type == 1:  # OPEN
            opened = decode_ulab_json(body, {"mode": int})
            if (
                state.active is not None
                or item_id in state.seen_ids
                or len(state.seen_ids) >= MAX_ITEM_IDS
                or opened["mode"] != mode
            ):
                raise ValueError("invalid OPEN state or repeated item ID")
            state.seen_ids.add(item_id)
            state.active = _WireItem(item_id=item_id, mode=mode)
            return

        item = state.active
        if item is None or item.item_id != item_id or item.mode != mode:
            raise ValueError("frame does not match active OPEN item")

        sender = "laptop" if state.direction == "c2s" else "phone"

        if mode in (1, 2):  # Encrypted META / DATA / END
            if frame_type == 2:
                if item.meta_seen or body_len == 0:
                    raise ValueError("invalid encrypted META")
                item.meta_seen = True
                return
            if not item.meta_seen:
                raise ValueError("missing encrypted META")
            if frame_type == 3:
                if chunk_index != item.chunks:
                    raise ValueError("encrypted DATA chunk index mismatch")
                item.chunks += 1
                item.data_bytes += body_len
                return
            if frame_type == 4:
                if chunk_index != item.chunks or body_len == 0:
                    raise ValueError("encrypted END chunk index mismatch")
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
            if item.meta_seen:
                raise ValueError("duplicate META")
            meta = decode_ulab_json(
                body,
                {"kind": str, "name": str, "media_type": str, "size": int, "chunk_size": int},
            )
            if meta["chunk_size"] != CHUNK_SIZE:
                raise ValueError("invalid chunk_size")
            kind = meta["kind"]
            name = meta["name"]
            media_type = meta["media_type"]
            size = meta["size"]
            if kind == "text":
                if name != "" or media_type != TEXT_MEDIA_TYPE or size > MAX_TEXT_SIZE:
                    raise ValueError("invalid text META")
            elif kind in ("image", "file"):
                _validate_safe_filename(name)
                if size > MAX_FILE_SIZE or not (1 <= len(media_type) <= 127):
                    raise ValueError("invalid file/image META size or media_type")
                if not all(" " <= ch <= "~" for ch in media_type):
                    raise ValueError("non-ASCII media_type")
                if kind == "image" and not media_type.startswith("image/"):
                    raise ValueError("invalid image media_type")
            else:
                raise ValueError("unknown META kind")
            item.kind = kind
            item.expected_size = size
            item.meta_seen = True
            return

        if not item.meta_seen or item.expected_size is None:
            raise ValueError("DATA or END before META")

        if frame_type == 3:  # DATA
            remaining = item.expected_size - item.data_bytes
            expected_chunk = min(CHUNK_SIZE, remaining)
            if remaining <= 0 or chunk_index != item.chunks or len(body) != expected_chunk:
                raise ValueError("DATA chunk index or expected size mismatch")
            item.chunks += 1
            item.data_bytes += len(body)
            item.sha.update(body)
            if item.kind == "text":
                item.text_buf.extend(body)
            return

        if frame_type == 4:  # END
            end_obj = decode_ulab_json(body, {"bytes": int, "chunks": int, "sha256": str})
            expected_chunks = 0 if item.expected_size == 0 else (item.expected_size + CHUNK_SIZE - 1) // CHUNK_SIZE
            digest = item.sha.hexdigest()
            if (
                chunk_index != item.chunks
                or item.chunks != expected_chunks
                or item.data_bytes != item.expected_size
                or end_obj["bytes"] != item.expected_size
                or end_obj["chunks"] != expected_chunks
                or not LOWERCASE_SHA256.fullmatch(end_obj["sha256"])
                or end_obj["sha256"] != digest
            ):
                raise ValueError("END digest, byte count, or chunk count mismatch")

            state.active = None
            if item.kind != "text":
                return

            full_text = bytes(item.text_buf).decode("utf-8")
            _assert_scalar_str(full_text)
            preview_text, was_truncated = truncate_utf8_clean(full_text, self.preview_max_bytes)

            self.on_observation(
                {
                    "kind": "visible_text",
                    "msg_id": item_id,
                    "sender": sender,
                    "wire_mode": MODE_NAMES[mode],
                    "text": preview_text,
                    "truncated": was_truncated,
                    "original_bytes": item.expected_size,
                    "timestamp": utc_now(),
                }
            )


class TranslationHub:
    """
    Thread-safe translation state, serialized private file export, tombstone clear,
    and SSE subscriber broadcaster with explicit resync-close on queue overflow.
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
        self.history_limit = max(20, history_limit)
        self.export_path = export_path
        self._lock = threading.Lock()
        self._export_lock = threading.Lock()
        self._history: deque[dict[str, Any]] = deque(maxlen=self.history_limit)
        self._subscribers: set[queue.Queue[dict[str, Any]]] = set()
        self._cleared_revision: int = 0
        self._last_ingested_clear_rev: int = -1
        # Identifies this hub process; revisions are only comparable within one instance.
        self.instance_id: str = uuid.uuid4().hex
        self._relay_instance_id: str | None = None
        self.total_translated: int = 0
        self.total_encrypted_observed: int = 0
        self.total_errors: int = 0
        # Optional test hooks to inject delays while verifying serialization and clear races
        self._export_write_hook: Callable[[], None] | None = None
        self._ingest_read_hook: Callable[[], None] | None = None
        if self.export_path is not None:
            ensure_private_dir(self.export_path.parent)

    def subscribe(self) -> queue.Queue[dict[str, Any]]:
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=64)
        with self._lock:
            self._subscribers.add(q)
        return q

    def unsubscribe(self, q: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            self._subscribers.discard(q)

    def _broadcast_event_locked(self, event_obj: dict[str, Any]) -> None:
        overflowed: list[queue.Queue[dict[str, Any]]] = []
        for sub in self._subscribers:
            try:
                sub.put_nowait(event_obj)
            except queue.Full:
                overflowed.append(sub)
        for sub in overflowed:
            self._subscribers.discard(sub)
            with suppress(queue.Empty):
                while True:
                    sub.get_nowait()
            with suppress(queue.Full):
                sub.put_nowait({"event": "resync_close"})

    def _write_export_locked(self, *, required: bool = False) -> None:
        if self.export_path is None:
            return
        with self._lock:
            snapshot_items = list(self._history)
            clear_rev = self._cleared_revision
        cfg_dict = self.service.config.to_public_dict()
        payload = {
            "updated_utc": utc_now(),
            "instance_id": self.instance_id,
            "cleared_revision": clear_rev,
            "config": cfg_dict,
            "items": snapshot_items,
        }
        tmp = self.export_path.parent / f".{self.export_path.name}.{uuid.uuid4().hex}.tmp"
        try:
            ensure_private_dir(self.export_path.parent)
            tmp.write_text(json.dumps(payload, ensure_ascii=False) + "\n", encoding="utf-8")
            apply_private_permissions(tmp, is_socket=False)
            if self._export_write_hook is not None:
                self._export_write_hook()
            os.replace(tmp, self.export_path)
            apply_private_permissions(self.export_path, is_socket=False)
        except OSError:
            if required:
                raise
        finally:
            with suppress(OSError):
                tmp.unlink(missing_ok=True)

    def export_state(self) -> None:
        with self._export_lock:
            self._write_export_locked()

    def clear_generation(self) -> int:
        """Current clear generation. Work started under an older generation must not be stored."""
        with self._lock:
            return self._cleared_revision

    def _append_and_export(self, record: dict[str, Any], generation: int | None = None) -> bool:
        """
        Append a record unless a clear happened after the work began (generation mismatch).
        The check and the append/export run under the same export lock as clear_history(),
        so a clear can never interleave between the check and the file write.
        """
        with self._export_lock:
            with self._lock:
                if generation is not None and generation != self._cleared_revision:
                    return False
                self._append_record_locked(record)
            self._write_export_locked()
            return True

    def _append_record_locked(self, record: dict[str, Any]) -> None:
        self.guard.commit(record["msg_id"], record)
        self._history.append(record)
        if record.get("status") == "encrypted":
            self.total_encrypted_observed += 1
        else:
            self.total_translated += 1
            if record.get("status") == "error":
                self.total_errors += 1
        self._broadcast_event_locked({
            **record, "instance_id": self.instance_id, "cleared_revision": self._cleared_revision,
        })

    def _discard_stale(self, msg_id: str) -> None:
        # Keep only a plaintext-free tombstone so the deleted item is never re-collected.
        self.guard.commit(msg_id, None)

    def _advance_relay_revision_locked(self, relay_rev: Any, relay_instance: Any) -> bool:
        """Only the first observer of a revision (file watcher or control reply) may clear."""
        if isinstance(relay_instance, str) and relay_instance != self._relay_instance_id:
            self._relay_instance_id = relay_instance
            self._last_ingested_clear_rev = -1
        if isinstance(relay_rev, int) and relay_rev > self._last_ingested_clear_rev:
            self._last_ingested_clear_rev = relay_rev
            return True
        return False

    def ingest_relay_file(self, path: Path) -> int:
        generation = self.clear_generation()
        if not path.is_file():
            return 0
        try:
            raw_text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            return 0
        if self._ingest_read_hook is not None:
            self._ingest_read_hook()
        try:
            payload = json.loads(raw_text)
        except ValueError:
            return 0
        if not isinstance(payload, dict):
            return 0

        items = payload.get("items")
        if not isinstance(items, list):
            return 0
        relay_instance = payload.get("instance_id")
        clear_rev = payload.get("cleared_revision")
        with self._export_lock:
            with self._lock:
                if generation != self._cleared_revision:
                    return 0
                same_instance = not isinstance(relay_instance, str) or relay_instance == self._relay_instance_id
                if same_instance and isinstance(clear_rev, int) and clear_rev < self._last_ingested_clear_rev:
                    return 0
                # Revision zero is the initial export. A first positive revision can
                # already contain messages received after the clear.
                if self._advance_relay_revision_locked(clear_rev, relay_instance) and clear_rev > 0:
                    self._clear_history_locked()
                added = 0
                for rec in items:
                    if not isinstance(rec, dict):
                        continue
                    mid = rec.get("msg_id")
                    if not isinstance(mid, str) or not mid.strip() or self.guard.has_seen(mid):
                        continue
                    self._append_record_locked(rec)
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
        clear_generation: int | None = None,
    ) -> dict[str, Any] | None:
        if self.guard.has_seen(msg_id):
            return None
        generation = self.clear_generation() if clear_generation is None else clear_generation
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
            "origin": "passive_wire",
            "authentication": "unverified",
            "content_authenticity": "aead_encrypted",
            "truncated": False,
            "original_bytes": data_bytes,
            "status": "encrypted",
            "error": None,
            "is_translated": True,
            "duplicate_blocked": False,
            "event": "translated_message",
        }
        if not self._append_and_export(record, generation):
            self._discard_stale(msg_id)
            return None
        return record

    def submit_sync(
        self,
        payload: dict[str, Any],
        *,
        bound_role: str = "dashboard",
        wire_mode: str = "DIRECT",
        origin: str = "dashboard_input",
        allow_empty: bool = False,
        clear_generation: int | None = None,
        expected_provider: str | None = None,
    ) -> tuple[bool, dict[str, Any]]:
        # Generation is captured when the observation/request arrived, before the (possibly
        # slow) translation starts. If a clear happens meanwhile, the result is discarded.
        generation = self.clear_generation() if clear_generation is None else clear_generation
        allowed, reason_or_id, cached = self.guard.inspect_and_claim(payload, bound_role=bound_role)
        if not allowed:
            if cached is not None:
                dup = dict(cached)
                dup["duplicate_blocked"] = True
                return False, dup
            raise ValueError(f"echo_or_duplicate_blocked:{reason_or_id}")

        text_val = str(payload.get("text") if payload.get("text") is not None else "")
        if not allow_empty and not text_val.strip():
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
        effective_mode = str(payload.get("wire_mode") or wire_mode)
        effective_origin = str(payload.get("origin") or origin)
        was_truncated = bool(payload.get("truncated", False))
        orig_bytes = int(payload.get("original_bytes", len(text_val.encode("utf-8"))))

        if effective_mode == "PLAINTEXT":
            authenticity = "unauthenticated"
        elif effective_mode == "HMACSHA256":
            authenticity = "hmac_unverified_by_relay"
        else:
            authenticity = "local_input"

        try:
            res = self.service.translate_sync(
                text_val,
                sender=sender,
                source_lang=src_lang,
                target_lang=dst_lang,
                expected_provider=expected_provider,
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
                "wire_mode": effective_mode,
                "origin": effective_origin,
                "authentication": "unverified" if effective_origin == "passive_wire" else "local",
                "content_authenticity": authenticity,
                "truncated": was_truncated,
                "original_bytes": orig_bytes,
                "translation_partial": res.partial,
                "translated_input_bytes": res.translated_input_bytes,
                "status": res.status,
                "error": res.error,
                "is_translated": True,
                "duplicate_blocked": False,
                "event": "translated_message",
            }
            if not self._append_and_export(record, generation):
                self._discard_stale(reason_or_id)
                raise ValueError("discarded_after_clear")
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
        origin: str = "dashboard_input",
        allow_empty: bool = False,
        clear_generation: int | None = None,
    ) -> tuple[bool, dict[str, Any]]:
        return await asyncio.to_thread(
            self.submit_sync,
            payload,
            bound_role=bound_role,
            wire_mode=wire_mode,
            origin=origin,
            allow_empty=allow_empty,
            clear_generation=clear_generation,
        )

    def _clear_history_locked(self) -> int:
        existing_ids = [str(item.get("msg_id") or "") for item in self._history]
        self._history.clear()
        self._cleared_revision += 1
        self.guard.scrub_plaintext(existing_ids)
        self._broadcast_event_locked({
            "event": "cleared", "instance_id": self.instance_id, "cleared_revision": self._cleared_revision,
        })
        return self._cleared_revision

    def clear_history(self, relay_rev: Any = None, relay_instance: Any = None) -> int:
        with self._export_lock:
            with self._lock:
                if isinstance(relay_rev, int) and not self._advance_relay_revision_locked(relay_rev, relay_instance):
                    return self._cleared_revision
                rev = self._clear_history_locked()
            self._write_export_locked(required=True)
            return rev

    def control_status(self) -> dict[str, Any]:
        """Small, bounded status for the control socket: config and counters only, never history."""
        with self._lock:
            clear_rev = self._cleared_revision
            stats = {
                "total_translated": self.total_translated,
                "total_encrypted_observed": self.total_encrypted_observed,
                "total_errors": self.total_errors,
                "history_count": len(self._history),
                "history_limit": self.history_limit,
            }
        return {
            "instance_id": self.instance_id,
            "cleared_revision": clear_rev,
            "stats": stats,
            "loop_guard": self.guard.stats(),
            "config": self.service.config.to_public_dict(),
        }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            items = list(self._history)
            clear_rev = self._cleared_revision
            stats = {
                "total_translated": self.total_translated,
                "total_encrypted_observed": self.total_encrypted_observed,
                "total_errors": self.total_errors,
                "history_count": len(items),
                "history_limit": self.history_limit,
            }
        return {
            "instance_id": self.instance_id,
            "cleared_revision": clear_rev,
            "items": items,
            "stats": stats,
            "loop_guard": self.guard.stats(),
            "config": self.service.config.to_public_dict(),
        }


class RelayControlServer:
    """
    Local control IPC for Relay <-> Dashboard synchronization (rules, clear, status).
    Uses AF_UNIX (0660 private dir) on POSIX, or authenticated loopback TCP on Windows.
    """

    def __init__(self, hub: TranslationHub, base_dir: Path) -> None:
        self.hub = hub
        self.base_dir = base_dir
        self.sock_path = base_dir / "control.sock"
        self.tcp_meta_path = base_dir / "control.json"
        self._secret = secrets.token_urlsafe(32)
        self._server: asyncio.AbstractServer | None = None
        self._ready = asyncio.Event()
        # Serializes start()/stop() so concurrent callers can never open two listeners.
        self._lifecycle_lock = asyncio.Lock()
        self.listeners_opened = 0

    async def start(self) -> None:
        async with self._lifecycle_lock:
            if self._server is not None:
                self._ready.set()
                return
            await self._start_locked()

    async def _start_locked(self) -> None:
        ensure_private_dir(self.base_dir)
        if hasattr(socket, "AF_UNIX") and os.name == "posix":
            with suppress(OSError):
                self.sock_path.unlink(missing_ok=True)
            self._server = await asyncio.start_unix_server(self._handle_client, path=str(self.sock_path))
            apply_private_permissions(self.sock_path, is_socket=True)
        else:
            self._server = await asyncio.start_server(self._handle_client, "127.0.0.1", 0)
            port = self._server.sockets[0].getsockname()[1]
            tmp = self.base_dir / f".control.{uuid.uuid4().hex}.tmp"
            tmp.write_text(json.dumps({"port": port, "secret": self._secret}), encoding="utf-8")
            apply_private_permissions(tmp, is_socket=False)
            os.replace(tmp, self.tcp_meta_path)
            apply_private_permissions(self.tcp_meta_path, is_socket=False)
        self.listeners_opened += 1
        await asyncio.to_thread(self.hub.export_state)
        self._ready.set()

    @property
    def is_listening(self) -> bool:
        return self._server is not None

    async def wait_ready(self) -> None:
        await self._ready.wait()

    async def stop(self) -> None:
        async with self._lifecycle_lock:
            if self._server is not None:
                self._server.close()
                with suppress(Exception):
                    await self._server.wait_closed()
                self._server = None
            self._ready.clear()
            with suppress(OSError):
                self.sock_path.unlink(missing_ok=True)
            with suppress(OSError):
                self.tcp_meta_path.unlink(missing_ok=True)

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.readline(), 4.0)
            if not raw or len(raw) > 8192:
                raise ValueError("invalid control request length")
            req = json.loads(raw.decode("utf-8"))
            if not isinstance(req, dict):
                raise ValueError("invalid control request")
            if not (hasattr(socket, "AF_UNIX") and os.name == "posix"):
                if not secrets.compare_digest(str(req.get("secret") or ""), self._secret):
                    raise ValueError("unauthorized control request")

            action = req.get("action")
            if action == "status":
                # Config and counters only. History stays in the private file the dashboard
                # already reads, so a long (1 MiB) transfer can never overflow this reply.
                val: Any = self.hub.control_status()
            elif action == "rules":
                payload = req.get("payload")
                if not isinstance(payload, dict):
                    raise ValueError("invalid rules payload")
                val = await asyncio.to_thread(
                    self.hub.service.update_rules,
                    payload,
                    require_consent_for_external=bool(req.get("require_consent", False)),
                )
                await asyncio.to_thread(self.hub.export_state)
            elif action == "clear":
                rev = await asyncio.to_thread(self.hub.clear_history)
                val = {"cleared_revision": rev, "instance_id": self.hub.instance_id}
            else:
                raise ValueError("unsupported control action")
            reply = {"ok": True, "value": val}
        except Exception as exc:
            reply = {"ok": False, "error": str(exc)[:180]}
        with suppress(Exception):
            writer.write((json.dumps(reply, ensure_ascii=False) + "\n").encode("utf-8"))
            await asyncio.wait_for(writer.drain(), 2.0)
        writer.close()
        with suppress(Exception):
            await writer.wait_closed()


def relay_control_request(translations_path: Path, request_obj: dict[str, Any], timeout: float = 3.0) -> Any | None:
    """
    Send a synchronous control request from dashboard.py to the running Relay process.
    Returns None if the relay control endpoint is not active; raises ValueError on explicit rejection.
    """
    base_dir = translations_path.parent
    sock_path = base_dir / "control.sock"
    tcp_meta_path = base_dir / "control.json"

    deadline = time.monotonic() + min(0.45, timeout)
    while True:
        if hasattr(socket, "AF_UNIX") and os.name == "posix" and sock_path.exists():
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                    sock.settimeout(timeout)
                    sock.connect(str(sock_path))
                    sock.sendall((json.dumps(request_obj, ensure_ascii=False) + "\n").encode("utf-8"))
                    with sock.makefile("rb") as fp:
                        line = fp.readline(256 * 1024)
                if not line:
                    return None
                res = json.loads(line.decode("utf-8"))
                if not res.get("ok"):
                    raise ValueError(str(res.get("error") or "relay control error"))
                return res.get("value")
            except OSError:
                return None

        if tcp_meta_path.is_file():
            try:
                meta = json.loads(tcp_meta_path.read_text(encoding="utf-8"))
                port = int(meta["port"])
                payload = {**request_obj, "secret": str(meta["secret"])}
                with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
                    sock.sendall((json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8"))
                    with sock.makefile("rb") as fp:
                        line = fp.readline(256 * 1024)
                if not line:
                    return None
                res = json.loads(line.decode("utf-8"))
                if not res.get("ok"):
                    raise ValueError(str(res.get("error") or "relay control error"))
                return res.get("value")
            except OSError:
                return None

        if time.monotonic() >= deadline:
            return None
        time.sleep(0.03)
