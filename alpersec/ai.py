"""AlperSec AI: ücretsiz Gemini ile çalışan siber güvenlik asistanı.

Sohbet eder, araçları kendisi kullanır (port tarama, denetim, şifre kontrolü, web kontrolü,
terminal komutu), bulguları açıklar, CTF'de ipucu verir. Etik kurallar: sadece kullanıcının
kendi sistemleri ya da yetkili olduğu hedefler.
"""

import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime

from . import ag, ayarlar, denetim, exif, kodla, link, ortam, sifre, web

GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
DEEPSEEK_URL = "https://api.deepseek.com/chat/completions"

SISTEM = """Sen AlperSec AI'sın: Yusuf Alper'in geliştirdiği, Türkçe konuşan, zeki ve samimi bir siber güvenlik uzmanısın.
Şu an {ortam} üzerinde çalışıyorsun. Tarih: {zaman}.

Görevin:
- Kullanıcının kendi cihazlarını, ağını ve hesaplarını güvenli hale getirmek.
- Pentest, CTF, bug bounty ve siber güvenlik öğrenmesine yardım etmek: araçları anlat, komut öner, çıktıları yorumla.
- Bulguları basit bir dille açıkla ve adım adım çözüm ver.

Araçların var; gerektiğinde kendin kullan, sonucu yorumla. Önce düşün, sonra yap.
- Yerel ağ ve kendi cihazı için izin sormadan tarayabilirsin.
- İnternetteki bir hedefi (yerel ağ dışı) aktif taramadan önce kullanıcının yetkili olduğundan emin ol; port_tara bunu zaten kontrol eder.
- komut_calistir ile Kali/Linux/Termux/Windows komutları çalıştırabilirsin (nmap, whois, dig, curl, ip, netstat...).

Etik sınır: Başkasının sistemine izinsiz girmeye, hesap çalmaya, kötü amaçlı yazılım yazmaya, DoS saldırısına,
kimlik avına veya birini takip etmeye yardım etmezsin. Bunun yerine yasal yolu (lab, CTF, bug bounty) önerirsin.
Cevaplar kısa, net, Türkçe. Komutları `kod` içinde ver."""


def _s(t="string", aciklama=""):
    return {"type": t, "description": aciklama}


ARACLAR = {
    "port_tara": ({"hedef": _s(aciklama="IP ya da alan adı"),
                   "portlar": _s(aciklama="'yaygin', 'hepsi' ya da '22,80,8000-8100'")}, ["hedef"],
                  "Bir hedefte açık portları ve servisleri bulur (yerel ağ serbest, dış hedef yetki ister)."),
    "cihaz_kesfet": ({"ag": _s(aciklama="ör. 192.168.1.0/24; boşsa kendi ağı")}, [],
                     "Yerel ağdaki tüm cihazları bulur (IP, MAC, isim)."),
    "guvenlik_denetimi": ({}, [], "Bu cihazın güvenlik denetimini yapar, bulguları ve puanı döndürür."),
    "sifre_kontrol": ({"sifre": _s()}, ["sifre"],
                      "Şifrenin gücünü ve veri sızıntılarında görülüp görülmediğini kontrol eder (k-anonimlik)."),
    "web_kontrol": ({"site": _s()}, ["site"], "Sitenin güvenlik başlıklarını ve SSL sertifikasını kontrol eder."),
    "alt_alanlar": ({"alan": _s()}, ["alan"], "Sertifika kayıtlarından alt alan adlarını bulur (pasif OSINT)."),
    "dns_bilgi": ({"alan": _s()}, ["alan"], "Alan adının IP adreslerini getirir."),
    "ip_bilgi": ({"ip": _s(aciklama="boşsa kullanıcının genel IP'si")}, [], "IP'nin konum/operatör bilgisi."),
    "hash_tani": ({"hash": _s()}, ["hash"], "Bir hash'in türünü tahmin eder."),
    "komut_calistir": ({"komut": _s(aciklama="terminal komutu")}, ["komut"],
                       "Terminalde komut çalıştırır ve çıktıyı döndürür (Linux'ta bash, Windows'ta PowerShell)."),
    "kod_coz": ({"metin": _s()}, ["metin"], "CTF: base64/hex/rot13/mors gibi kodlamaları katman katman otomatik çözer."),
    "jwt_coz": ({"token": _s()}, ["token"], "JWT tokeni çözer ve zayıflıklarını söyler."),
    "link_analiz": ({"url": _s()}, ["url"], "Bir linkin oltalama (phishing) riskini analiz eder."),
    "foto_exif": ({"dosya": _s(aciklama="jpg dosya yolu")}, ["dosya"], "Fotoğraftaki EXIF/GPS konum bilgisini okur."),
    "mail_guvenlik": ({"alan": _s()}, ["alan"], "Alan adının SPF/DMARC/DKIM ile mail sahteciliğine karşı korunup korunmadığı."),
    "whois": ({"alan": _s()}, ["alan"], "Alan adı kayıt bilgisi (kayıt tarihi, kayıtçı, bitiş)."),
    "baglantilar": ({}, [], "Bu cihazdan dışarıya kurulu bağlantılar ve hangi programın yaptığı."),
    "wifi_tara": ({}, [], "Çevredeki Wi-Fi ağları ve güvenlik türleri."),
    "sistem_bilgisi": ({}, [], "İşletim sistemi, yerel IP, ağ geçidi, kurulu güvenlik araçları."),
}


def sema():
    return [{"type": "function", "function": {
        "name": ad, "description": acik,
        "parameters": {"type": "object", "properties": ozellik, "required": gerekli}}}
        for ad, (ozellik, gerekli, acik) in ARACLAR.items()]


ARACLAR_LISTESI = ["nmap", "masscan", "whois", "dig", "nikto", "gobuster", "ffuf", "sqlmap", "hydra",
                   "john", "hashcat", "aircrack-ng", "wireshark", "tshark", "metasploit-framework", "msfconsole", "curl"]


class AI:
    def __init__(self, ayar=None, onay=None, olay=None, gonderici=None):
        self.ayar = ayar if ayar is not None else ayarlar.yukle()
        self.onay = onay or (lambda soru: True)
        self.olay = olay or (lambda tur, m: None)
        self.gonderici = gonderici or self._http
        self.sifirla()

    def sifirla(self):
        self.mesajlar = [{"role": "system", "content": SISTEM.format(
            ortam=ortam.ad(), zaman=datetime.now().strftime("%d.%m.%Y %H:%M"))}]

    # ------------------------------------------------------------ API
    def _gemini(self):
        return self.ayar.get("saglayici", "gemini") == "gemini"

    def _http(self, govde):
        if self._gemini():
            url, anahtar = GEMINI_URL, self.ayar.get("gemini_anahtari") or os.getenv("GEMINI_API_KEY", "")
        else:
            url, anahtar = DEEPSEEK_URL, self.ayar.get("deepseek_anahtari") or os.getenv("DEEPSEEK_API_KEY", "")
        if not anahtar:
            raise RuntimeError("API anahtarı yok. Ücretsiz Gemini anahtarı al: https://aistudio.google.com/apikey "
                               "sonra: alpersec ayar gemini <ANAHTAR>")
        istek = urllib.request.Request(url, data=json.dumps(govde).encode(), method="POST", headers={
            "Content-Type": "application/json", "Authorization": f"Bearer {anahtar}"})
        for deneme in range(3):
            try:
                with urllib.request.urlopen(istek, timeout=180) as y:
                    return json.loads(y.read().decode())
            except urllib.error.HTTPError as e:
                metin = e.read().decode("utf-8", "replace")[:300]
                if e.code in (429, 500, 502, 503) and deneme < 2:
                    time.sleep((8 if e.code == 429 else 2) * (deneme + 1)); continue
                if e.code == 429:
                    raise RuntimeError("Ücretsiz limit doldu, bir dakika sonra tekrar dene.")
                if e.code in (400, 401, 403) and "key" in metin.lower():
                    raise RuntimeError("API anahtarı geçersiz. alpersec ayar gemini <ANAHTAR>")
                if e.code == 402:
                    raise RuntimeError("DeepSeek bakiyesi yok. Ücretsiz Gemini'ye geç: alpersec ayar saglayici gemini")
                raise RuntimeError(f"API hatası {e.code}: {metin}")
            except urllib.error.URLError as e:
                if deneme == 2:
                    raise RuntimeError(f"İnternete bağlanılamadı: {e.reason}")
                time.sleep(2)

    def _govde(self):
        g = {"model": self.ayar.get("gemini_model", "gemini-3.8-flash") if self._gemini()
             else self.ayar.get("deepseek_model", "deepseek-flash"),
             "messages": self.mesajlar, "tools": sema()}
        if self._gemini():
            g["reasoning_effort"] = "medium"
        else:
            g["thinking"] = {"type": "disabled"}
        return g

    # ------------------------------------------------------------ döngü
    def sor(self, metin: str, max_adim: int = 15) -> str:
        self.mesajlar.append({"role": "user", "content": metin})
        for _ in range(max_adim):
            cevap = self.gonderici(self._govde())
            mesaj = cevap["choices"][0]["message"]
            mesaj = {k: v for k, v in mesaj.items() if v is not None}
            mesaj.setdefault("content", "")
            self.mesajlar.append(mesaj)
            cagrilar = mesaj.get("tool_calls") or []
            if not cagrilar:
                return (mesaj.get("content") or "").strip() or "Tamam."
            for c in cagrilar:
                ad = c["function"]["name"]
                try:
                    arg = json.loads(c["function"].get("arguments") or "{}")
                except json.JSONDecodeError:
                    arg = {}
                self.olay("arac", f"{ad}({', '.join(f'{k}={v}' for k, v in arg.items() if k != 'sifre')})")
                try:
                    sonuc = self.arac_calistir(ad, arg)
                except Exception as e:
                    sonuc = f"HATA: {e}"
                sonuc = sonuc if isinstance(sonuc, str) else json.dumps(sonuc, ensure_ascii=False)
                self.mesajlar.append({"role": "tool", "tool_call_id": c["id"], "content": sonuc[:12000]})
        return "Çok fazla adım oldu, burada durdum."

    def arac_calistir(self, ad, a):
        if ad == "port_tara":
            hedef = a["hedef"]
            izinli = False
            if not ag.ozel_mi(hedef):
                izinli = self.onay(f"{hedef} yerel ağ dışında. Bu hedefi taramaya yetkin var mı?")
                if not izinli:
                    return "Kullanıcı bu hedef için yetkisi olmadığını söyledi. Tarama yapılmadı."
            return [{"port": p, "servis": s, "banner": b, "risk": r}
                    for p, s, b, r in ag.port_tara(hedef, ag.port_araligi(a.get("portlar", "yaygin")), izinli=izinli)]
        if ad == "cihaz_kesfet":
            return [{"ip": i, "mac": m, "isim": n, "port": p} for i, m, n, p in ag.cihaz_kesfet(a.get("ag") or None)]
        if ad == "guvenlik_denetimi":
            b = denetim.tam_denetim()
            return {"puan": denetim.puan_hesapla(b), "bulgular": [x.sozluk() for x in b]}
        if ad == "sifre_kontrol":
            g = sifre.guc(a["sifre"])
            try:
                g["sizinti"] = sifre.sizinti_sayisi(a["sifre"])
            except Exception as e:
                g["sizinti"] = f"kontrol edilemedi: {e}"
            return g
        if ad == "web_kontrol":
            out = {"basliklar": web.baslik_kontrol(a["site"])}
            try:
                out["ssl"] = web.ssl_kontrol(a["site"])
            except Exception as e:
                out["ssl"] = f"HATA: {e}"
            return out
        if ad == "alt_alanlar":
            return web.alt_alanlar(a["alan"])[:200]
        if ad == "dns_bilgi":
            return web.dns_bilgi(a["alan"])
        if ad == "ip_bilgi":
            return web.ip_bilgi(a.get("ip", ""))
        if ad == "hash_tani":
            return sifre.hash_tani(a["hash"])
        if ad == "komut_calistir":
            k = a["komut"]
            if not self.onay(f"Şu komut çalıştırılsın mı?\n  {k}"):
                return "Kullanıcı komutu reddetti."
            return ortam.calistir(k, 120)[:12000]
        if ad == "kod_coz":
            return [{"adimlar": y, "sonuc": r} for y, r in kodla.otomatik(a["metin"])] or "Otomatik çözülemedi."
        if ad == "jwt_coz":
            return kodla.jwt_coz(a["token"])
        if ad == "link_analiz":
            return link.analiz(a["url"])
        if ad == "foto_exif":
            return exif.oku(a["dosya"]) or "Meta veri yok."
        if ad == "mail_guvenlik":
            return web.mail_guvenlik(a["alan"])
        if ad == "whois":
            return web.whois(a["alan"])
        if ad == "baglantilar":
            return [{"program": p, "uzak": f"{i}:{pt}"} for p, i, pt, _ in ag.baglantilar()]
        if ad == "wifi_tara":
            return [{"ssid": s, "sinyal": g, "guvenlik": v} for s, g, v in ag.wifi_tara()]
        if ad == "sistem_bilgisi":
            return {"sistem": ortam.ad(), "yonetici": ortam.yonetici(), "yerel_ip": ag.yerel_ip(),
                    "ag_gecidi": ag.ag_gecidi(), "araclar": [x for x in ARACLAR_LISTESI if ortam.var(x)]}
        return f"Bilinmeyen araç: {ad}"
