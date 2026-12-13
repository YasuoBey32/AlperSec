"""Fotoğraf meta verisi: JPEG içindeki EXIF bilgilerini (telefon modeli, tarih, GPS konumu) okur ve temizler.

Paylaştığın bir fotoğraf evinin konumunu ele verebilir. Saf Python, Pillow gerekmez.
"""

import struct

ETIKETLER = {0x010F: "Marka", 0x0110: "Model", 0x0131: "Yazılım", 0x0132: "Tarih", 0x9003: "Çekim tarihi",
             0x013B: "Sanatçı", 0x8298: "Telif", 0xA434: "Lens", 0x829A: "Pozlama", 0x8827: "ISO",
             0xA002: "Genişlik", 0xA003: "Yükseklik", 0x8769: "_exif", 0x8825: "_gps", 0xA431: "Seri no",
             0x9010: "Saat dilimi"}
TIP_BOYUT = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}


def _exif_bul(veri: bytes):
    if veri[:2] != b"\xff\xd8":
        raise ValueError("JPEG değil (şimdilik sadece .jpg/.jpeg destekleniyor)")
    i = 2
    while i < len(veri) - 4:
        if veri[i] != 0xFF:
            break
        isaret = veri[i + 1]
        boy = struct.unpack(">H", veri[i + 2:i + 4])[0]
        if isaret == 0xE1 and veri[i + 4:i + 10] == b"Exif\x00\x00":
            return veri[i + 10:i + 2 + boy], i, boy + 2
        if isaret == 0xDA:
            break
        i += 2 + boy
    return None, None, None


def _ifd_oku(t: bytes, ofs: int, e: str) -> dict:
    out = {}
    try:
        n = struct.unpack(e + "H", t[ofs:ofs + 2])[0]
    except struct.error:
        return out
    for k in range(n):
        g = ofs + 2 + k * 12
        etiket, tip, sayi = struct.unpack(e + "HHI", t[g:g + 8])
        boyut = TIP_BOYUT.get(tip, 1) * sayi
        yer = g + 8 if boyut <= 4 else struct.unpack(e + "I", t[g + 8:g + 12])[0]
        ham = t[yer:yer + boyut]
        try:
            if tip == 2:
                deger = ham.rstrip(b"\x00").decode("utf-8", "replace")
            elif tip == 3:
                deger = struct.unpack(e + "H" * sayi, ham)
            elif tip == 4:
                deger = struct.unpack(e + "I" * sayi, ham)
            elif tip in (5, 10):
                f = "I" if tip == 5 else "i"
                p = struct.unpack(e + f * (2 * sayi), ham)
                deger = tuple(p[j] / p[j + 1] if p[j + 1] else 0 for j in range(0, len(p), 2))
            else:
                deger = ham
        except struct.error:
            continue
        if isinstance(deger, tuple) and len(deger) == 1:
            deger = deger[0]
        out[etiket] = deger
    return out


def oku(yol: str) -> dict:
    with open(yol, "rb") as f:
        veri = f.read()
    t, _, _ = _exif_bul(veri)
    if not t:
        return {}
    e = "<" if t[:2] == b"II" else ">"
    ilk = struct.unpack(e + "I", t[4:8])[0]
    ana = _ifd_oku(t, ilk, e)
    sonuc = {}
    if 0x8769 in ana:
        ana.update(_ifd_oku(t, ana[0x8769], e))
    for k, v in ana.items():
        ad = ETIKETLER.get(k)
        if ad and not ad.startswith("_") and not isinstance(v, bytes):
            sonuc[ad] = v
    if 0x8825 in ana:
        gps = _ifd_oku(t, ana[0x8825], e)
        try:
            enlem = _derece(gps[2]) * (-1 if gps.get(1) == "S" else 1)
            boylam = _derece(gps[4]) * (-1 if gps.get(3) == "W" else 1)
            sonuc["GPS"] = (round(enlem, 6), round(boylam, 6))
            sonuc["Harita"] = f"https://www.google.com/maps?q={enlem:.6f},{boylam:.6f}"
        except (KeyError, TypeError):
            pass
    return sonuc


def _derece(d):
    return d[0] + d[1] / 60 + d[2] / 3600


def temizle(yol: str, cikti: str = None) -> str:
    """EXIF bloğunu tamamen siler, yeni dosya yazar (orijinal korunur)."""
    with open(yol, "rb") as f:
        veri = f.read()
    _, bas, boy = _exif_bul(veri)
    if bas is None:
        temiz = veri
    else:
        temiz = veri[:bas] + veri[bas + boy:]
    if not cikti:
        nokta = yol.rfind(".")
        cikti = (yol[:nokta] if nokta > 0 else yol) + "_temiz.jpg"
    with open(cikti, "wb") as f:
        f.write(temiz)
    return cikti
