"""Ayarlar: ~/.alpersec/ayarlar.json (Windows'ta %USERPROFILE%\\.alpersec)."""

import json
from pathlib import Path

KLASOR = Path.home() / ".alpersec"
DOSYA = KLASOR / "ayarlar.json"

VARSAYILAN = {
    "saglayici": "gemini",            # gemini (ücretsiz) | deepseek
    "gemini_anahtari": "",
    "gemini_model": "gemini-3.8-flash",
    "deepseek_anahtari": "",
    "deepseek_model": "deepseek-flash",
    "komut_onayi": True,              # AI komut çalıştırmadan önce sorsun
}


def yukle() -> dict:
    a = dict(VARSAYILAN)
    try:
        a.update(json.loads(DOSYA.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        pass
    return a


def kaydet(a: dict):
    KLASOR.mkdir(parents=True, exist_ok=True)
    DOSYA.write_text(json.dumps(a, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        DOSYA.chmod(0o600)
    except OSError:
        pass
