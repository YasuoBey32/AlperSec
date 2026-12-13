"""Hangi sistemdeyiz? Windows, Kali, Termux (Android), Linux, macOS."""

import os
import platform
import shutil
import subprocess


def termux() -> bool:
    return "com.termux" in os.getenv("PREFIX", "") or os.path.isdir("/data/data/com.termux")


def kali() -> bool:
    try:
        with open("/etc/os-release", encoding="utf-8") as f:
            return "kali" in f.read().lower()
    except OSError:
        return False


def ad() -> str:
    s = platform.system()
    if s == "Windows":
        return "Windows"
    if s == "Darwin":
        return "macOS"
    if termux():
        return "Termux (Android)"
    if kali():
        return "Kali Linux"
    if s == "Linux":
        return "Linux"
    return s


def windows() -> bool:
    return platform.system() == "Windows"


def var(program: str) -> bool:
    return shutil.which(program) is not None


def calistir(komut, zaman=20) -> str:
    """Komutu çalıştırır, çıktıyı (stdout+stderr) döndürür. Hata vermez."""
    try:
        if windows() and isinstance(komut, str):
            komut = ["powershell", "-NoProfile", "-Command", komut]
        r = subprocess.run(komut, shell=isinstance(komut, str), capture_output=True,
                           text=True, timeout=zaman, encoding="utf-8", errors="replace")
        return (r.stdout + r.stderr).strip()
    except Exception as e:  # komut yoksa, zaman aşımı vb.
        return f"HATA: {e}"


def yonetici() -> bool:
    try:
        if windows():
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False
