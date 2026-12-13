"""Şifre araçları: sızıntı kontrolü (k-anonimlik), güç ölçer, güçlü şifre üretici, hash tanıyıcı.

Sızıntı kontrolünde şifren ASLA internete gitmez: SHA-1 özetinin sadece ilk 5 karakteri
Have I Been Pwned'a gönderilir, eşleşme kontrolü senin cihazında yapılır.
"""

import hashlib
import math
import re
import secrets
import string
import urllib.request

KELIMELER = ("elma armut kiraz kalem defter masa kapi pencere deniz dag orman nehir bulut yildiz gunes ay "
             "kartal aslan kaplan kurt tilki sincap balina yunus kedi kopek at ceylan simit cay kahve lokum "
             "afyon kaymak sucuk zeytin limon nane tarcin roket robot kod klavye ekran fare sifre kale kilit "
             "anahtar kopru tunel ruzgar firtina simsek kar yagmur bahar yaz kis guz").split()

YAYGIN_SIFRELER = {"123456", "123456789", "12345678", "password", "qwerty", "111111", "123123", "000000",
                   "1234567", "abc123", "password1", "1q2w3e4r", "qwerty123", "iloveyou", "admin", "sifre",
                   "galatasaray", "fenerbahce", "besiktas", "trabzonspor", "12345", "1234", "asdasd", "qweasd"}


def sizinti_sayisi(sifre: str, zaman: int = 10) -> int:
    """Şifre bilinen veri sızıntılarında kaç kez görüldü? (0 = hiç)."""
    h = hashlib.sha1(sifre.encode("utf-8")).hexdigest().upper()
    on, son = h[:5], h[5:]
    istek = urllib.request.Request(f"https://api.pwnedpasswords.com/range/{on}",
                                   headers={"User-Agent": "AlperSec", "Add-Padding": "true"})
    with urllib.request.urlopen(istek, timeout=zaman) as y:
        for satir in y.read().decode().splitlines():
            ek, _, sayi = satir.partition(":")
            if ek == son:
                return int(sayi)
    return 0


def guc(sifre: str) -> dict:
    """Yaklaşık entropi, kırılma süresi ve öneriler."""
    havuz = 0
    if re.search(r"[a-z]", sifre): havuz += 26
    if re.search(r"[A-Z]", sifre): havuz += 26
    if re.search(r"\d", sifre): havuz += 10
    if re.search(r"[^a-zA-Z0-9]", sifre): havuz += 33
    entropi = len(sifre) * math.log2(havuz) if havuz else 0
    oneriler = []
    if sifre.lower() in YAYGIN_SIFRELER:
        entropi = min(entropi, 5)
        oneriler.append("Bu dünyanın en yaygın şifrelerinden biri")
    if re.search(r"(.)\1\1", sifre):
        entropi *= 0.8; oneriler.append("Aynı karakteri üst üste tekrarlama")
    if re.search(r"(19|20)\d\d", sifre):
        entropi *= 0.85; oneriler.append("Doğum yılı gibi tarihler kolay tahmin edilir")
    if len(sifre) < 12: oneriler.append("En az 12 karakter kullan")
    if havuz < 60: oneriler.append("Büyük/küçük harf, rakam ve sembolü karıştır")
    saniye = 2 ** entropi / 1e10  # saniyede 10 milyar deneme (güçlü GPU)
    return {"entropi": round(entropi, 1), "sure": sure_yaz(saniye),
            "seviye": "ÇOK ZAYIF" if entropi < 28 else "ZAYIF" if entropi < 40 else
                      "ORTA" if entropi < 60 else "GÜÇLÜ" if entropi < 80 else "ÇOK GÜÇLÜ",
            "oneriler": oneriler}


def sure_yaz(s: float) -> str:
    for birim, b in (("milyar yıl", 3.15e16), ("milyon yıl", 3.15e13), ("yıl", 3.15e7),
                     ("gün", 86400), ("saat", 3600), ("dakika", 60), ("saniye", 1)):
        if s >= b:
            return f"{s / b:,.0f} {birim}".replace(",", ".")
    return "anında"


def uret(uzunluk: int = 20, semboller: bool = True) -> str:
    havuz = string.ascii_letters + string.digits + ("!@#$%^&*-_=+?" if semboller else "")
    while True:
        s = "".join(secrets.choice(havuz) for _ in range(uzunluk))
        if (any(c.islower() for c in s) and any(c.isupper() for c in s) and any(c.isdigit() for c in s)):
            return s


def parola_cumlesi(kelime: int = 5) -> str:
    """Akılda kalan ama güçlü: kartal-simit-roket-bulut-afyon-42"""
    return "-".join(secrets.choice(KELIMELER) for _ in range(kelime)) + f"-{secrets.randbelow(100)}"


HASH_TURLERI = [
    (r"^\$2[aby]\$\d\d\$.{53}$", "bcrypt"),
    (r"^\$argon2(id|i|d)\$", "Argon2"),
    (r"^\$6\$", "SHA-512 crypt (Linux /etc/shadow)"),
    (r"^\$5\$", "SHA-256 crypt"),
    (r"^\$1\$", "MD5 crypt"),
    (r"^\$y\$", "yescrypt (yeni Linux /etc/shadow)"),
    (r"^[a-f0-9]{32}$", "MD5 veya NTLM"),
    (r"^[a-f0-9]{40}$", "SHA-1"),
    (r"^[a-f0-9]{56}$", "SHA-224"),
    (r"^[a-f0-9]{64}$", "SHA-256"),
    (r"^[a-f0-9]{96}$", "SHA-384"),
    (r"^[a-f0-9]{128}$", "SHA-512"),
    (r"^[a-f0-9]{8}$", "CRC32"),
]


def hash_tani(h: str) -> list:
    h = h.strip()
    return [ad for desen, ad in HASH_TURLERI if re.match(desen, h, re.I)] or ["Bilinmiyor"]


def hash_hesapla(metin: str) -> dict:
    b = metin.encode("utf-8")
    return {ad: hashlib.new(ad, b).hexdigest() for ad in ("md5", "sha1", "sha256", "sha512")}
