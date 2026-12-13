"""AlperSec Akademi: internetsiz siber güvenlik dersleri + CTF görevleri.

Bayraklar AlperSec{...} biçimindedir. Cevaplar kodda düz yazılmaz, sadece SHA-256 özetleri tutulur.
"""

import hashlib
import json

from . import ayarlar

DERSLER = [
    ("Siber güvenliğe giriş", """\
Siber güvenlik üç şeyi korur (CIA üçlüsü):
  • Gizlilik (Confidentiality): bilgiyi sadece yetkili kişiler görsün.
  • Bütünlük (Integrity): bilgi izinsiz değişmesin.
  • Erişilebilirlik (Availability): sistem lazım olduğunda çalışsın.
Hacker türleri: White hat (izinli, iyi niyetli), Black hat (izinsiz, suç), Grey hat (arada).
ALTIN KURAL: İzni olmayan bir sistemi taramak/denemek Türkiye'de TCK 243-245 kapsamında suçtur.
Yasal pratik için: kendi lab'ın, CTF yarışmaları, TryHackMe, HackTheBox, bug bounty programları."""),
    ("Ağların temeli: IP, port, protokol", """\
IP adresi cihazın ağdaki adresidir. 192.168.x.x, 10.x.x.x, 172.16-31.x.x ÖZEL (yerel) adreslerdir.
Port, bir cihazdaki 'kapı' numarasıdır (0-65535). Her servis bir kapıyı dinler:
  22 SSH · 80 HTTP · 443 HTTPS · 445 SMB · 3389 RDP · 3306 MySQL · 5555 ADB
TCP güvenilirdir (üçlü el sıkışma: SYN → SYN/ACK → ACK). UDP hızlıdır ama garanti vermez.
Dene:  alpersec ag      (ağındaki cihazları bulur)
       alpersec port 192.168.1.1"""),
    ("Keşif (Recon) ve OSINT", """\
Saldırının %80'i keşiftir. İki tür:
  • Pasif: hedefe dokunmadan bilgi toplama (whois, DNS, sertifika kayıtları, Google dorks).
  • Aktif: hedefe paket gönderme (port tarama, dizin tarama). İzin gerekir!
Sertifika şeffaflık kayıtları bir sitenin tüm alt alanlarını gösterir:
       alpersec altalan ornek.com
Kali'de: whois, dig, theHarvester, amass, subfinder."""),
    ("Port tarama ve Nmap", """\
Nmap ağ taramanın İsviçre çakısıdır:
  nmap -sV 192.168.1.10          servis sürümlerini bul
  nmap -sC -sV -p- hedef         tüm portlar + varsayılan scriptler
  nmap -sn 192.168.1.0/24        sadece canlı cihazlar
  nmap --script vuln hedef       bilinen zafiyetleri kontrol et
AlperSec nmap olmadan da tarar:  alpersec port hedef --portlar 1-1024
Bulduğun servis sürümünü 'searchsploit' ya da cve.org'da arayarak bilinen açıkları öğren."""),
    ("Şifreler ve hash'ler", """\
Siteler şifreni düz değil, hash'lenmiş saklar. Hash tek yönlüdür ama zayıf şifreler
sözlük saldırısıyla bulunur (john, hashcat + rockyou.txt).
  MD5/SHA1: hızlı → kırması kolay. bcrypt/Argon2: yavaş → güvenli.
  'Salt' aynı şifrelerin aynı hash'i vermesini engeller.
Korunma: her siteye farklı, uzun şifre + şifre yöneticisi + 2FA.
Dene:  alpersec sifre        (sızıntı + güç kontrolü)
       alpersec hash <hash>  (türünü tanı)"""),
    ("Web güvenliği: OWASP Top 10", """\
En yaygın web açıkları:
  • Injection (SQLi): kullanıcı girdisi sorguya karışır → ' OR 1=1 --
  • XSS: sayfaya zararlı JavaScript enjekte edilir → <script>alert(1)</script>
  • Kırık erişim kontrolü: /api/user/5 yerine /api/user/6 → başkasının verisi (IDOR)
  • Güvenlik yanlış yapılandırması: açık panel, varsayılan şifre, eksik başlıklar
Pratik: DVWA, OWASP Juice Shop, PortSwigger Web Security Academy (ücretsiz).
Dene:  alpersec web siten.com"""),
    ("Linux yetki yükseltme", """\
Bir sisteme düşük yetkiyle girdikten sonra root olmanın yolları:
  sudo -l                       şifresiz çalıştırabildiğin komutlar
  find / -perm -4000 2>/dev/null  SUID bitli programlar → GTFOBins'e bak
  cat /etc/crontab              root'un çalıştırdığı yazılabilir scriptler
  uname -a                      çekirdek açığı var mı
Araç: linpeas.sh. Savunma: alpersec denetim bunları senin sisteminde kontrol eder."""),
    ("Wi-Fi güvenliği", """\
WEP birkaç dakikada kırılır. WPA2-PSK'da zayıf şifre, yakalanan el sıkışmadan sözlükle bulunur.
WPS PIN'i kaba kuvvete açıktır → modemde WPS'i kapat.
WPA3 en güvenlisidir. Kafe Wi-Fi'ında VPN kullan.
Kali araçları (SADECE kendi ağında): aircrack-ng, wifite, hcxdumptool."""),
    ("Sosyal mühendislik ve oltalama", """\
En zayıf halka insandır. Oltalama (phishing) belirtileri:
  • Acele ettiren dil: 'Hesabınız 24 saat içinde kapanacak!'
  • Benzer alan adı: paypa1.com, turkiye-gov.net
  • Beklenmeyen ek ya da link, SMS'le gelen kargo/ceza linkleri
Korunma: linke tıklamadan adresi kontrol et, 2FA kullan, SMS kodunu kimseye söyleme."""),
    ("Kendini koru: 10 maddelik kontrol listesi", """\
  1. Her hesaba farklı şifre + şifre yöneticisi (Bitwarden ücretsiz)
  2. 2FA: SMS yerine uygulama (Google Authenticator, Aegis)
  3. Telefon ve bilgisayar güncel
  4. Modem şifresi değişik, WPS kapalı, WPA2/WPA3
  5. Kablosuz hata ayıklama (ADB) kapalı
  6. Uygulamalara sadece gereken izinler
  7. Önemli dosyaların yedeği (3-2-1 kuralı)
  8. Kafe Wi-Fi'ında VPN
  9. Bilinmeyen APK/EXE kurma
 10. Ayda bir:  alpersec denetim"""),
]

GOREVLER = [
    {"ad": "İlk adım", "zorluk": 1, "puan": 50, "kategori": "Kodlama",
     "soru": "Bu metin hangi kodlamayla yazılmış? Çöz ve bayrağı bul:\n  QWxwZXJTZWN7YjRzM182NF9rMGxheV9kM2cxbF9tMX0=",
     "ipucu": "Sonu '=' ile bitiyorsa genelde Base64'tür. Linux: echo ... | base64 -d",
     "ozet": "57dae3770c1564d4075359130dfdfc7b57aca93fb027e91bb725ae2dbb483053"},
    {"ad": "Sezar'ın torunu", "zorluk": 1, "puan": 50, "kategori": "Kripto",
     "soru": "Harfler 13 kaydırılmış:\n  NycreFrp{ebg13_frmne_fvserfv}",
     "ipucu": "ROT13. Linux: echo ... | tr 'A-Za-z' 'N-ZA-Mn-za-m'",
     "ozet": "3867b61f6ad6cdc1c47f65c85997a77a3c8459098034672c3cd93d53e408a6aa"},
    {"ad": "Onaltılık", "zorluk": 1, "puan": 50, "kategori": "Kodlama",
     "soru": "416c7065725365637b6865785f306b75796162316c31793072756d7d",
     "ipucu": "Hex. Python: bytes.fromhex('...').decode()",
     "ozet": "15acc0599acee18140460b974e71b57d4034a9481c612240ac436ad8089dbe15"},
    {"ad": "Sıfırlar ve birler", "zorluk": 1, "puan": 50, "kategori": "Kodlama",
     "soru": "01000001 01101100 01110000 01100101 01110010 01010011 01100101 01100011 "
             "01111011 00110001 01101110 00110100 01110010 00110001 01111101",
     "ipucu": "Her 8 bit bir ASCII karakter.",
     "ozet": "426c3ba694dfc27a9c6fdbfcf7376871fa13b8988994c88122c0fa1752311a6e"},
    {"ad": "Kapı numarası", "zorluk": 1, "puan": 75, "kategori": "Ağ",
     "soru": "WannaCry fidye yazılımı hangi portu kullanan protokol üzerinden yayıldı?\n"
             "Bayrak biçimi: AlperSec{PORT}",
     "ipucu": "Windows dosya paylaşımı (SMB).",
     "ozet": "7c54244bcf81fec978602ccdd47cb5654ece56f3d7932c11f353bf3d74277583"},
    {"ad": "Sızan özet", "zorluk": 2, "puan": 100, "kategori": "Şifre kırma",
     "soru": "Bir veritabanından şu SHA-1 sızdı. Kullanıcının şifresi ne?\n  7c4a8d09ca3762af61e59520943dc26494f8941b\n"
             "Bayrak biçimi: AlperSec{sifre}",
     "ipucu": "Dünyanın en yaygın şifresi. 'alpersec hash' ile türünü gör, sonra yaygın şifreleri dene.",
     "ozet": "483d7d574c6158f17563e8b80d28a0b6d64525603b3aaa66025b1edbcbed44e3"},
    {"ad": "Yırtıcı kuş", "zorluk": 2, "puan": 125, "kategori": "Şifre kırma",
     "soru": "MD5: 457d69d43352f6464b9b4a0e7228ee0a\nŞifre küçük harfli, Türkçe bir yırtıcı kuş adı.\n"
             "Bayrak biçimi: AlperSec{sifre}",
     "ipucu": "Küçük bir kelime listesi yap (sahin, atmaca, kartal...) ve her birinin MD5'ini hesapla.",
     "ozet": "8eb6b1f3654893c82cbe3257d7bede3e95a86d025fa07678934448ab97aa883c"},
    {"ad": "Tek bayt", "zorluk": 3, "puan": 150, "kategori": "Kripto",
     "soru": "Bayrak tek bir baytla XOR'lanıp hex'e çevrildi:\n  6b465a4f58794f4951521a58755e194175481e535e57",
     "ipucu": "İlk harfin 'A' olduğunu biliyorsun: 0x6b XOR ord('A') = anahtar.",
     "ozet": "6b84aa011da851bc0be05d20474bc8083f633c34742fe796d0a845f92ba34894"},
    {"ad": "İmzasız token", "zorluk": 2, "puan": 125, "kategori": "Web",
     "soru": "Bir sitenin çerezinde bu JWT var. İçinde ne saklanıyor?\n  "
             "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJrdWxsYW5pY2kiOiAibWlzYWZpciIsICJyb2wiOiAidXNlciIsICJiYXlyYWsiOiAiQWxwZXJTZWN7and0X2ltemFzaXpfb2xtYXp9In0.",
     "ipucu": "JWT üç parçadır, noktalarla ayrılır. Ortadaki Base64URL kodlu JSON.",
     "ozet": "9f934ab157fd91059ddc09e5a9b2d9043e3c30ed88e3db54224633a9b01e4ef5"},
    {"ad": "Kaba kuvvet", "zorluk": 2, "puan": 150, "kategori": "Adli bilişim",
     "soru": "Sunucunun /var/log/auth.log dosyasından bir parça. Saldırganın IP'si hangisi?\n"
             "  Dec 13 03:14:01 sunucu sshd[811]: Accepted publickey for yusuf from 192.168.1.20 port 51234\n"
             "  Dec 13 03:15:22 sunucu sshd[902]: Failed password for root from 185.220.101.47 port 40112\n"
             "  Dec 13 03:15:23 sunucu sshd[903]: Failed password for root from 185.220.101.47 port 40114\n"
             "  Dec 13 03:15:25 sunucu sshd[904]: Failed password for admin from 185.220.101.47 port 40118\n"
             "  Dec 13 03:15:31 sunucu sshd[911]: Failed password for invalid user test from 185.220.101.47 port 40130\n"
             "  Dec 13 03:16:02 sunucu sshd[925]: Accepted password for root from 185.220.101.47 port 40188\n"
             "Bayrak biçimi: AlperSec{IP}",
     "ipucu": "Çok sayıda 'Failed password' sonrası 'Accepted'... grep 'Failed' auth.log | awk '{print $11}' | sort | uniq -c",
     "ozet": "593876fd26c99849e1e797370f2055727480d3c1a51350086e0cc343f4a33a2b"},
]

ILERLEME = ayarlar.KLASOR / "ilerleme.json"


def _ozet(b: str) -> str:
    return hashlib.sha256(b.strip().encode()).hexdigest()


def ilerleme() -> dict:
    try:
        return json.loads(ILERLEME.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"cozulen": [], "okunan": []}


def _kaydet(i):
    ayarlar.KLASOR.mkdir(parents=True, exist_ok=True)
    ILERLEME.write_text(json.dumps(i, ensure_ascii=False), encoding="utf-8")


def bayrak_dene(no: int, bayrak: str) -> bool:
    g = GOREVLER[no]
    if _ozet(bayrak) != g["ozet"]:
        return False
    i = ilerleme()
    if no not in i["cozulen"]:
        i["cozulen"].append(no)
        _kaydet(i)
    return True


def ders_okundu(no: int):
    i = ilerleme()
    if no not in i["okunan"]:
        i["okunan"].append(no)
        _kaydet(i)


def toplam_puan() -> int:
    return sum(GOREVLER[n]["puan"] for n in ilerleme()["cozulen"] if n < len(GOREVLER))


def rutbe(puan: int) -> str:
    for esik, ad in ((1000, "Elit Hacker 💀"), (700, "Uzman"), (400, "Pentester"), (150, "Çırak"), (0, "Script Kiddie")):
        if puan >= esik:
            return ad
