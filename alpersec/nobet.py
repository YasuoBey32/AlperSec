"""Dosya nöbetçisi: bir klasörün parmak izini alır, sonra hangi dosyaların eklendiğini, silindiğini
ya da değiştirildiğini söyler. Fidye yazılımı, arka kapı ya da izinsiz değişiklik tespiti için."""

import hashlib
import json
import os
from datetime import datetime
from pathlib import Path

from . import ayarlar

KLASOR = ayarlar.KLASOR / "nobet"


def _dosya_ozet(yol: Path) -> str:
    h = hashlib.sha256()
    with open(yol, "rb") as f:
        for parca in iter(lambda: f.read(1 << 20), b""):
            h.update(parca)
    return h.hexdigest()


def tara(klasor: str, sinir: int = 20000) -> dict:
    kok = Path(klasor).expanduser().resolve()
    sonuc = {}
    for i, yol in enumerate(p for p in kok.rglob("*") if p.is_file()):
        if i >= sinir:
            break
        try:
            sonuc[str(yol.relative_to(kok))] = _dosya_ozet(yol)
        except OSError:
            pass
    return sonuc


def _kayit(klasor: str) -> Path:
    ad = hashlib.sha1(str(Path(klasor).expanduser().resolve()).encode()).hexdigest()[:12]
    return KLASOR / f"{ad}.json"


def parmak_izi_al(klasor: str) -> int:
    KLASOR.mkdir(parents=True, exist_ok=True)
    veri = tara(klasor)
    _kayit(klasor).write_text(json.dumps({"klasor": str(Path(klasor).expanduser().resolve()),
                                          "tarih": datetime.now().isoformat(timespec="seconds"),
                                          "dosyalar": veri}), encoding="utf-8")
    return len(veri)


def karsilastir(klasor: str) -> dict:
    k = _kayit(klasor)
    if not k.exists():
        raise FileNotFoundError("Bu klasörün parmak izi yok. Önce: alpersec nobet <klasör> --kaydet")
    eski = json.loads(k.read_text(encoding="utf-8"))
    yeni = tara(klasor)
    e = eski["dosyalar"]
    return {"tarih": eski["tarih"],
            "eklenen": sorted(set(yeni) - set(e)),
            "silinen": sorted(set(e) - set(yeni)),
            "degisen": sorted(f for f in set(e) & set(yeni) if e[f] != yeni[f])}
