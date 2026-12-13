"""CTF dönüştürücü (CyberChef lite): kodlama çöz/kodla, otomatik çözücü, Sezar/XOR kaba kuvvet, JWT çözücü."""

import base64
import binascii
import codecs
import json
import re
import urllib.parse

MORS = {"A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.", "G": "--.", "H": "....", "I": "..",
        "J": ".---", "K": "-.-", "L": ".-..", "M": "--", "N": "-.", "O": "---", "P": ".--.", "Q": "--.-", "R": ".-.",
        "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-", "Y": "-.--", "Z": "--..",
        "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-", "5": ".....", "6": "-....",
        "7": "--...", "8": "---..", "9": "----.", "{": "-.--.", "}": "-.--.-", "_": "..--.-", " ": "/"}
MORS_TERS = {v: k for k, v in MORS.items()}


def _b64_coz(s):
    s = re.sub(r"\s", "", s)
    s += "=" * (-len(s) % 4)
    return (base64.urlsafe_b64decode(s) if ("-" in s or "_" in s) else base64.b64decode(s, validate=True)).decode("utf-8")


KODLAMALAR = {
    "base64": (lambda s: base64.b64encode(s.encode()).decode(), _b64_coz),
    "base32": (lambda s: base64.b32encode(s.encode()).decode(),
               lambda s: base64.b32decode(re.sub(r"\s", "", s).upper() + "=" * (-len(re.sub(r"\s", "", s)) % 8)).decode()),
    "base85": (lambda s: base64.b85encode(s.encode()).decode(), lambda s: base64.b85decode(s.strip()).decode()),
    "hex": (lambda s: s.encode().hex(), lambda s: bytes.fromhex(re.sub(r"0x|\\x|[\s:]", "", s)).decode()),
    "ikili": (lambda s: " ".join(format(b, "08b") for b in s.encode()),
              lambda s: bytes(int(b, 2) for b in re.findall(r"[01]{8}", s.replace(" ", ""))).decode()),
    "sekizli": (lambda s: " ".join(format(b, "03o") for b in s.encode()),
                lambda s: bytes(int(b, 8) for b in s.split()).decode()),
    "ondalik": (lambda s: " ".join(str(b) for b in s.encode()),
                lambda s: bytes(int(b) for b in re.findall(r"\d+", s)).decode()),
    "url": (lambda s: urllib.parse.quote(s, safe=""), urllib.parse.unquote),
    "rot13": (lambda s: codecs.encode(s, "rot13"), lambda s: codecs.encode(s, "rot13")),
    "rot47": (lambda s: _rot47(s), lambda s: _rot47(s)),
    "mors": (lambda s: " ".join(MORS.get(c, "?") for c in s.upper()),
             lambda s: "".join(MORS_TERS.get(k, "?") for k in s.replace("|", "/").split())),
    "ters": (lambda s: s[::-1], lambda s: s[::-1]),
}


def _rot47(s):
    return "".join(chr(33 + (ord(c) - 33 + 47) % 94) if 33 <= ord(c) <= 126 else c for c in s)


def kodla(tur, metin):
    return KODLAMALAR[tur][0](metin)


def coz(tur, metin):
    return KODLAMALAR[tur][1](metin)


def _okunur(s: str) -> float:
    if not s:
        return 0
    iyi = sum(c.isalnum() or c in " _{}-.,:!?'\"\n" for c in s)
    return iyi / len(s)


def bayrak_mi(s: str) -> bool:
    return bool(re.search(r"[A-Za-z0-9_]{2,15}\{[^}]{2,}\}", s))


def otomatik(metin: str, derinlik: int = 6):
    """Metni katman katman çözmeye çalışır (base64 → hex → rot13 ...). [(adımlar, sonuç)] döndürür."""
    sonuclar, ziyaret = [], set()

    def gez(s, yol):
        if len(yol) > derinlik or s in ziyaret:
            return
        ziyaret.add(s)
        if yol and (bayrak_mi(s) or (_okunur(s) > 0.95 and len(yol) >= 1)):
            sonuclar.append((yol, s))
            if bayrak_mi(s):
                return
        for tur in ("base64", "base32", "base85", "hex", "ikili", "ondalik", "sekizli", "url", "mors"):
            if tur == "mors" and not re.fullmatch(r"[.\-/| ]+", s):
                continue
            try:
                r = coz(tur, s)
            except Exception:
                continue
            if r and r != s and "?" not in r and _okunur(r) > 0.85:
                gez(r, yol + [tur])
        if yol and not any(t in ("rot13", "rot47", "ters") for t in yol[-1:]):
            for tur in ("rot13", "rot47", "ters"):
                r = coz(tur, s)
                if bayrak_mi(r):
                    gez(r, yol + [tur])

    gez(metin.strip(), [])
    sonuclar.sort(key=lambda x: (not bayrak_mi(x[1]), len(x[0])))
    return sonuclar[:10]


def sezar_kaba(metin: str):
    """26 kaydırmanın hepsi; olası Türkçe/İngilizce kelime içerenler önde."""
    kelimeler = ("the", "and", "flag", "bir", "ve", "bu", "sifre", "alpersec", "ctf")
    out = []
    for k in range(1, 26):
        s = "".join(chr((ord(c) - b + k) % 26 + b) if c.isascii() and c.isalpha() else c
                    for c in metin for b in [65 if c.isupper() else 97])
        puan = sum(w in s.lower() for w in kelimeler) + (5 if bayrak_mi(s) else 0)
        out.append((k, s, puan))
    return sorted(out, key=lambda x: -x[2])


def xor_kaba(veri: str):
    """Tek baytlık XOR anahtarını dener (hex ya da düz metin girdi)."""
    try:
        b = bytes.fromhex(re.sub(r"\s", "", veri))
    except ValueError:
        b = veri.encode("latin-1", "replace")
    out = []
    for k in range(256):
        s = bytes(x ^ k for x in b).decode("latin-1")
        out.append((k, s, _okunur(s) + (1 if bayrak_mi(s) else 0)))
    return sorted(out, key=lambda x: -x[2])[:5]


def jwt_coz(token: str) -> dict:
    p = token.strip().split(".")
    if len(p) < 2:
        raise ValueError("JWT değil (nokta ile ayrılmış en az 2 parça olmalı)")
    baslik = json.loads(_b64_coz(p[0]))
    yuk = json.loads(_b64_coz(p[1]))
    uyarilar = []
    alg = str(baslik.get("alg", "")).lower()
    if alg == "none":
        uyarilar.append("KRİTİK: alg=none → imza yok, token istenildiği gibi değiştirilebilir")
    if alg.startswith("hs"):
        uyarilar.append("HS* algoritması: gizli anahtar zayıfsa kırılabilir (hashcat -m 16500)")
    if "exp" not in yuk:
        uyarilar.append("Süresi yok (exp): token sonsuza kadar geçerli")
    else:
        from datetime import datetime
        try:
            uyarilar.append("Bitiş: " + datetime.fromtimestamp(int(yuk["exp"])).strftime("%d.%m.%Y %H:%M"))
        except (ValueError, OSError):
            pass
    return {"baslik": baslik, "yuk": yuk, "imza": p[2] if len(p) > 2 else "", "uyarilar": uyarilar}
