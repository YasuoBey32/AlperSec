"""Oltalama (phishing) link analizi: bir linke tıklamadan önce ne kadar şüpheli olduğunu söyler."""

import ipaddress
import re
import urllib.parse
import urllib.request

KISALTICILAR = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rebrand.ly",
                "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "s.id", "v.gd", "lnkd.in"}
MARKALAR = ["paypal", "apple", "google", "microsoft", "instagram", "facebook", "whatsapp", "netflix", "amazon",
            "steam", "discord", "binance", "garanti", "akbank", "isbank", "ziraat", "yapikredi", "halkbank",
            "vakifbank", "qnb", "enpara", "papara", "edevlet", "turkiye", "ptt", "yurtici", "aras", "mng",
            "trendyol", "hepsiburada", "n11", "sahibinden", "getir", "turkcell", "vodafone", "turktelekom"]
SUPHELI_UZANTI = {"zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "cf", "ga", "work", "rest",
                  "cam", "icu", "monster", "buzz", "sbs", "cfd"}
RESMI = {"turkiye.gov.tr", "ptt.gov.tr", "google.com", "apple.com", "microsoft.com", "paypal.com", "instagram.com",
         "facebook.com", "whatsapp.com", "netflix.com", "amazon.com", "amazon.com.tr", "steampowered.com",
         "trendyol.com", "hepsiburada.com", "garantibbva.com.tr", "akbank.com", "isbank.com.tr", "ziraatbank.com.tr"}
TAKLIT = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def kok_alan(host: str) -> str:
    p = host.split(".")
    if len(p) >= 3 and p[-2] in ("com", "gov", "org", "net", "edu", "co", "bel", "k12", "web", "gen") and len(p[-1]) == 2:
        return ".".join(p[-3:])
    return ".".join(p[-2:])


def analiz(url: str, takip: bool = True) -> dict:
    if "://" not in url:
        url = "http://" + url
    u = urllib.parse.urlparse(url)
    host = (u.hostname or "").lower()
    puan, nedenler = 0, []

    def ekle(p, neden):
        nonlocal puan
        puan += p
        nedenler.append((p, neden))

    try:
        ipaddress.ip_address(host)
        ekle(30, "Alan adı yerine çıplak IP adresi kullanılmış")
    except ValueError:
        pass
    if host.startswith("xn--") or ".xn--" in host:
        ekle(35, "Punycode (xn--): Kiril harflerle sahte alan adı olabilir (аpple.com gibi)")
    if u.scheme == "http":
        ekle(10, "Şifresiz HTTP (giriş sayfası olamaz)")
    if "@" in u.netloc:
        ekle(35, "Adreste '@' var: gerçek hedef @ işaretinden sonraki kısım")
    if host in KISALTICILAR:
        ekle(15, "Link kısaltıcı: gerçek hedef gizli")
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in SUPHELI_UZANTI:
        ekle(15, f".{tld} uzantısı oltalamada çok kullanılır")
    if host.count(".") >= 4:
        ekle(15, "Çok fazla alt alan (marka.com.giris.dogrulama.xyz gibi)")
    if host.count("-") >= 3:
        ekle(10, "Alan adında çok fazla tire")
    if len(url) > 120:
        ekle(5, "Çok uzun adres")
    kok = kok_alan(host)
    duz = host.translate(TAKLIT).replace("-", "").replace(".", "")
    for m in MARKALAR:
        if m in duz and not any(kok == r or kok.endswith("." + r) for r in RESMI) and not kok.startswith(m + "."):
            ekle(35, f"'{m}' markasını taklit ediyor ama resmi alan adı değil ({kok})")
            break
    if re.search(r"(login|giris|dogrula|verify|update|guncelle|hesap|account|secure|guvenlik|odeme|iade|kargo|ceza)",
                 host + u.path, re.I):
        ekle(10, "Aciliyet/giriş kelimeleri (doğrula, giriş, kargo, ceza, iade...)")
    if re.search(r"\.(apk|exe|scr|bat|msi|js|vbs)(\?|$)", u.path, re.I):
        ekle(30, "Doğrudan çalıştırılabilir dosya indiriyor (apk/exe)")

    son = url
    if takip:
        try:
            istek = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(istek, timeout=8) as y:
                son = y.geturl()
            if urllib.parse.urlparse(son).hostname != host:
                ekle(5, f"Başka bir adrese yönlendiriyor: {urllib.parse.urlparse(son).hostname}")
        except Exception:
            pass
    puan = min(100, puan)
    karar = "TEHLİKELİ" if puan >= 50 else "ŞÜPHELİ" if puan >= 25 else "MUHTEMELEN GÜVENLİ"
    return {"url": url, "alan": host, "kok": kok, "son_adres": son, "risk": puan, "karar": karar, "nedenler": nedenler}
