"""Terminal renkleri ve çıktı yardımcıları (Windows dahil, bağımlılık yok)."""

import os
import sys

_ACIK = sys.stdout.isatty() and os.getenv("NO_COLOR") is None

if os.name == "nt":  # Windows 10+ ANSI desteğini aç
    try:
        import ctypes
        k = ctypes.windll.kernel32
        h = k.GetStdHandle(-11)
        m = ctypes.c_uint32()
        if k.GetConsoleMode(h, ctypes.byref(m)):
            k.SetConsoleMode(h, m.value | 0x0004)
    except Exception:
        _ACIK = False
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass


def _r(kod):
    return (lambda s: f"\033[{kod}m{s}\033[0m") if _ACIK else (lambda s: str(s))


kirmizi = _r("91")
yesil = _r("92")
sari = _r("93")
mavi = _r("94")
mor = _r("95")
camgobegi = _r("96")
gri = _r("90")
kalin = _r("1")

BANNER = r"""
 █████╗ ██╗     ██████╗ ███████╗██████╗ ███████╗███████╗ ██████╗
██╔══██╗██║     ██╔══██╗██╔════╝██╔══██╗██╔════╝██╔════╝██╔════╝
███████║██║     ██████╔╝█████╗  ██████╔╝███████╗█████╗  ██║
██╔══██║██║     ██╔═══╝ ██╔══╝  ██╔══██╗╚════██║██╔══╝  ██║
██║  ██║███████╗██║     ███████╗██║  ██║███████║███████╗╚██████╗
╚═╝  ╚═╝╚══════╝╚═╝     ╚══════╝╚═╝  ╚═╝╚══════╝╚══════╝ ╚═════╝"""


def banner(surum, platform_adi):
    print(camgobegi(BANNER))
    print(gri(f"   v{surum} · {platform_adi} · yapay zekalı güvenlik aracı · sadece izinli sistemlerde kullan\n"))


def tamam(m):
    print(f" {yesil('[+]')} {m}")


def bilgi(m):
    print(f" {mavi('[*]')} {m}")


def uyari(m):
    print(f" {sari('[!]')} {m}")


def hata(m):
    print(f" {kirmizi('[-]')} {m}")


SEVIYE_RENK = {"KRİTİK": kirmizi, "YÜKSEK": kirmizi, "ORTA": sari, "DÜŞÜK": mavi, "BİLGİ": gri, "İYİ": yesil}


def bulgu(seviye, baslik, detay=""):
    r = SEVIYE_RENK.get(seviye, str)
    print(f"  {r(f'[{seviye}]'):<20} {baslik}" + (gri(f"  — {detay}") if detay else ""))
