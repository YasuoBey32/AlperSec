"""Web güvenlik kontrolü ve pasif keşif (OSINT).

Hepsi pasiftir: siteye normal bir ziyaretçi gibi tek istek atar ya da halka açık kayıtları okur
(sertifika şeffaflık kayıtları, DNS). Saldırı yapmaz.
"""

import json
import socket
import ssl
import urllib.parse
import urllib.request
from datetime import datetime, timezone

GUVENLIK_BASLIKLARI = {
    "strict-transport-security": ("YÜKSEK", "HSTS yok: bağlantı HTTP'ye düşürülebilir"),
    "content-security-policy": ("ORTA", "CSP yok: XSS saldırılarına karşı ek koruma eksik"),
    "x-frame-options": ("ORTA", "Clickjacking koruması yok (X-Frame-Options / frame-ancestors)"),
    "x-content-type-options": ("DÜŞÜK", "X-Content-Type-Options: nosniff yok"),
    "referrer-policy": ("DÜŞÜK", "Referrer-Policy yok"),
    "permissions-policy": ("DÜŞÜK", "Permissions-Policy yok"),
}
SIZDIRAN = ("server", "x-powered-by", "x-aspnet-version", "x-generator")
UA = {"User-Agent": "Mozilla/5.0 (AlperSec guvenlik kontrolu)"}


def _url(hedef: str) -> str:
    return hedef if "://" in hedef else "https://" + hedef


def baslik_kontrol(hedef: str, zaman=10) -> dict:
    url = _url(hedef)
    istek = urllib.request.Request(url, headers=UA)
    ctx = ssl.create_default_context()
    try:
        y = urllib.request.urlopen(istek, timeout=zaman, context=ctx)
    except urllib.error.HTTPError as e:
        y = e
    basliklar = {k.lower(): v for k, v in y.headers.items()}
    eksik = [(sev, aciklama) for h, (sev, aciklama) in GUVENLIK_BASLIKLARI.items() if h not in basliklar]
    sizinti = {h: basliklar[h] for h in SIZDIRAN if h in basliklar}
    cerezler = [c for k, c in y.headers.items() if k.lower() == "set-cookie"]
    zayif_cerez = [c.split("=")[0] for c in cerezler
                   if "secure" not in c.lower() or "httponly" not in c.lower()]
    not_ = 100 - sum({"YÜKSEK": 20, "ORTA": 12, "DÜŞÜK": 5}[s] for s, _ in eksik) - 5 * len(sizinti) - 5 * len(zayif_cerez)
    return {"url": y.geturl() if hasattr(y, "geturl") else url, "durum": getattr(y, "status", getattr(y, "code", 0)),
            "eksik": eksik, "sizinti": sizinti, "zayif_cerez": zayif_cerez,
            "not": max(0, not_), "harf": _harf(max(0, not_))}


def _harf(n):
    return "A+" if n >= 95 else "A" if n >= 85 else "B" if n >= 70 else "C" if n >= 55 else "D" if n >= 40 else "F"


def ssl_kontrol(alan: str, port=443, zaman=8) -> dict:
    alan = urllib.parse.urlparse(_url(alan)).hostname
    ctx = ssl.create_default_context()
    with socket.create_connection((alan, port), timeout=zaman) as s:
        with ctx.wrap_socket(s, server_hostname=alan) as t:
            sertifika = t.getpeercert()
            surum = t.version()
            sifre = t.cipher()[0]
    bitis = datetime.strptime(sertifika["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    kalan = (bitis - datetime.now(timezone.utc)).days
    veren = dict(x[0] for x in sertifika.get("issuer", []))
    return {"alan": alan, "tls": surum, "sifreleme": sifre, "veren": veren.get("organizationName", "?"),
            "bitis": bitis.strftime("%d.%m.%Y"), "kalan_gun": kalan,
            "sanlar": [v for k, v in sertifika.get("subjectAltName", []) if k == "DNS"][:20]}


def alt_alanlar(alan: str, zaman=25) -> list:
    """Sertifika şeffaflık kayıtlarından (crt.sh) alt alan adları — tamamen pasif."""
    alan = alan.lower().strip().replace("https://", "").replace("http://", "").split("/")[0]
    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(alan)}&output=json"
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=zaman) as y:
        veri = json.loads(y.read().decode() or "[]")
    sonuc = set()
    for kayit in veri:
        for ad in kayit.get("name_value", "").splitlines():
            ad = ad.strip().lower().lstrip("*.")
            if ad.endswith(alan):
                sonuc.add(ad)
    return sorted(sonuc)


def dns_bilgi(alan: str) -> dict:
    alan = urllib.parse.urlparse(_url(alan)).hostname
    try:
        ad, takma, ipler = socket.gethostbyname_ex(alan)
    except OSError as e:
        return {"alan": alan, "hata": str(e)}
    try:
        ipv6 = sorted({a[4][0] for a in socket.getaddrinfo(alan, None, socket.AF_INET6)})
    except OSError:
        ipv6 = []
    return {"alan": alan, "ipv4": ipler, "ipv6": ipv6, "takma": takma}


def ip_bilgi(ip: str = "") -> dict:
    """Bir IP'nin (boşsa senin genel IP'nin) ülke/şehir/operatör bilgisi."""
    with urllib.request.urlopen(f"https://ipinfo.io/{ip}/json".replace("//json", "/json"), timeout=10) as y:
        return json.loads(y.read().decode())
