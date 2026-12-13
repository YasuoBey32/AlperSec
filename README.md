<div align="center">

```
 █████╗ ██╗     ██████╗ ███████╗██████╗ ███████╗███████╗ ██████╗
██╔══██╗██║     ██╔══██╗██╔════╝██╔══██╗██╔════╝██╔════╝██╔════╝
███████║██║     ██████╔╝█████╗  ██████╔╝███████╗█████╗  ██║
██╔══██║██║     ██╔═══╝ ██╔══╝  ██╔══██╗╚════██║██╔══╝  ██║
██║  ██║███████╗██║     ███████╗██║  ██║███████║███████╗╚██████╗
╚═╝  ╚═╝╚══════╝╚═╝     ╚══════╝╚═╝  ╚═╝╚══════╝╚══════╝ ╚═════╝
```

**Kali · Termux · Linux · Windows — yapay zekalı, hepsi bir arada siber güvenlik aracı**

![Sürüm](https://img.shields.io/badge/sürüm-1.1.0-00e5a0)
![Python](https://img.shields.io/badge/python-3.9+-3776AB?logo=python&logoColor=white)
![Kali](https://img.shields.io/badge/Kali-Linux-557C94?logo=kalilinux&logoColor=white)
![Termux](https://img.shields.io/badge/Termux-Android-000000?logo=android&logoColor=3DDC84)
![Windows](https://img.shields.io/badge/Windows-10%2F11-0078D6?logo=windows&logoColor=white)
![AI](https://img.shields.io/badge/AI-Gemini%20(ücretsiz)-4285F4?logo=googlegemini&logoColor=white)
![Bağımlılık](https://img.shields.io/badge/bağımlılık-0-success)
![Lisans](https://img.shields.io/badge/lisans-MIT-yellow)
[![Build](https://github.com/YasuoBey32/AlperSec/actions/workflows/build.yml/badge.svg)](https://github.com/YasuoBey32/AlperSec/actions)

</div>

---

## ⚡ Nedir?

**AlperSec**, tek komutla cihazını, ağını ve şifrelerini tarayıp zayıf noktaları bulan, nasıl düzelteceğini Türkçe anlatan ve **ücretsiz Gemini** ile çalışan bir **hacker asistanı** barındıran açık kaynak bir güvenlik aracıdır.

Hem yeni başlayanlar ("telefonum güvende mi?") hem pentester'lar ("bu nmap çıktısını yorumla") için.
Saf Python, **sıfır bağımlılık**: Kali'de, Termux'ta, Windows'ta aynı kod çalışır.

```
$ alpersec denetim
  [KRİTİK]  Modemde Telnet açık (192.168.1.1:23)
            🔧 Modem arayüzünden Telnet'i kapat, firmware'i güncelle.
  [YÜKSEK]  Tehlikeli port ağa açık: 5555/ADB
  [İYİ]     Güvenlik duvarı açık
  Güvenlik puanı: 61/100
```

## 🧰 Özellikler

| | Modül | Ne yapar |
|---|---|---|
| 🛡 | **Güvenlik denetimi** | Açık portlar, güvenlik duvarı, Defender, UAC, SMBv1, RDP, BitLocker, güncellemeler (Windows) · SSH, UFW, SUID, şifresiz hesaplar, sudo (Linux/Kali) · ADB, güvenlik yaması, root (Android/Termux) · modem ve Wi-Fi. **100 üzerinden puan** + çözüm |
| 📡 | **Ağ keşfi** | Ağındaki tüm cihazları bulur (IP, MAC, isim). Tanımadığın cihaz var mı gör |
| 🔍 | **Port tarayıcı** | nmap'siz, çok iş parçacıklı TCP tarama + servis/sürüm tanıma + risk notu |
| 🔑 | **Şifre sızıntı kontrolü** | Şifren 800+ milyon sızıntıda var mı? **Şifren asla gönderilmez** (k-anonimlik) |
| 🎲 | **Şifre üretici** | Kriptografik rastgele şifre ve akılda kalan parola cümlesi |
| 🌐 | **Web güvenlik notu** | Güvenlik başlıkları, çerezler, sürüm sızıntısı, SSL sertifikası → A+…F notu |
| 🕵 | **OSINT** | Alt alan adları (sertifika kayıtları), DNS, IP konum/operatör |
| #️⃣ | **Hash araçları** | Hash türü tanıma (MD5, SHA, bcrypt, Linux shadow...) ve hesaplama |
| 🧩 | **CTF çözücü** | Base64/32/85, hex, ikili, sekizli, URL, ROT13/47, mors... **katman katman otomatik** çözer. Sezar ve XOR kaba kuvvet |
| 🎫 | **JWT çözücü** | Token içeriğini gösterir, `alg=none`, süresiz token gibi zayıflıkları yakalar |
| 🎣 | **Olta link analizi** | Tıklamadan önce: marka taklidi (garanti-giris.xyz), punycode, IP adresli link, kısaltıcı, APK indirme → risk puanı |
| 📸 | **Foto konum bulucu** | Fotoğraftaki telefon modeli, tarih ve **GPS konumu** + harita linki; tek tuşla temizler |
| ✉ | **Mail sahteciliği** | SPF, DMARC, DKIM: biri senin alan adın adına sahte mail atabilir mi? |
| 📇 | **Whois + DNS** | RDAP ile kayıt bilgisi, DNS-over-HTTPS ile tüm kayıtlar (dig gerekmez) |
| 👁 | **Casus bağlantı izleyici** | Hangi program hangi sunucuyla konuşuyor |
| 📶 | **Wi-Fi tarayıcı** | Çevredeki ağlar, sinyal ve şifreleme (açık/WEP uyarısı) |
| 🗂 | **Dosya nöbetçisi** | Klasörün parmak izini alır; eklenen, silinen, değişen dosyaları yakalar (fidye yazılımı/arka kapı) |
| 🚪 | **Dizin tarayıcı** | `.git`, `.env`, yedek, panel gibi açıkta unutulmuş dosyaları bulur (sadece izinli hedef) |
| 🧮 | **Subnet hesaplayıcı** | Ağ, maske, yayın, host aralığı |
| 🤖 | **AlperSec AI** | Ücretsiz Gemini ile sohbet eden asistan. Araçları **kendisi kullanır**: "ağımı tara ve riskleri anlat" |
| 📚 | **Akademi** | 10 Türkçe ders: ağlar, recon, nmap, hash, OWASP, yetki yükseltme, Wi-Fi, oltalama |
| 🚩 | **CTF** | 10 internetsiz görev, puan ve rütbe sistemi (Script Kiddie → Elit Hacker 💀) |
| 📄 | **HTML rapor** | Denetimden karanlık temalı, paylaşılabilir rapor |

## 📦 Kurulum

### 🐉 Kali Linux / Ubuntu / Debian
```bash
git clone https://github.com/YasuoBey32/AlperSec
cd AlperSec && bash install.sh
alpersec
```

### 📱 Termux (Android)
```bash
pkg install -y git python
git clone https://github.com/YasuoBey32/AlperSec
cd AlperSec && bash install.sh
alpersec
```

### 🪟 Windows
[**Releases**](https://github.com/YasuoBey32/AlperSec/releases/latest) sayfasından **`AlperSec.exe`**'yi indir, çift tıkla. Python gerekmez.

> Python varsa: `git clone ...` sonra `alpersec.bat`

### 🐍 pip (her yerde)
```bash
pip install git+https://github.com/YasuoBey32/AlperSec
```

## 🚀 Kullanım

Argümansız `alpersec` yazınca **menü** açılır. Ya da direkt komut:

| Komut | Açıklama |
|---|---|
| `alpersec denetim --rapor` | Tam güvenlik denetimi + HTML rapor |
| `alpersec ag` | Yerel ağdaki cihazlar |
| `alpersec port 192.168.1.1 -p 1-1024` | Port tarama |
| `alpersec sifre` | Şifre sızıntı/güç kontrolü (gizli giriş) |
| `alpersec sifre -u` | Güçlü şifre üret |
| `alpersec web site.com` | Web güvenlik notu |
| `alpersec altalan site.com` | Alt alan adları |
| `alpersec hash <hash>` | Hash türü |
| `alpersec ip` | Genel IP'n ve konumu |
| `alpersec coz <metin>` | CTF kodlamalarını otomatik çöz (`--sezar`, `--xor`) |
| `alpersec jwt <token>` | JWT çöz |
| `alpersec link <url>` | Oltalama riski |
| `alpersec foto resim.jpg --temizle` | EXIF/GPS oku ve temizle |
| `alpersec mail site.com` | SPF/DMARC/DKIM |
| `alpersec whois site.com` / `alpersec dns site.com` | Kayıt ve DNS bilgisi |
| `alpersec baglanti --isim` | Dışarıya bağlantılar |
| `alpersec wifi` | Çevredeki Wi-Fi'lar |
| `alpersec nobet ~/Belgeler --kaydet` | Klasör parmak izi (sonra `--kaydet`siz kontrol) |
| `alpersec dizin site.com --izinli` | Dizin keşfi (yetkili hedef) |
| `alpersec subnet 10.0.0.0/22` | Subnet hesapla |
| `alpersec ai "ağımı tara ve riskleri anlat"` | AI asistan |
| `alpersec akademi` / `alpersec ctf` | Dersler / CTF |
| `alpersec ayar gemini <ANAHTAR>` | AI anahtarını kaydet |

## 🤖 AlperSec AI (ücretsiz)

1. [aistudio.google.com/apikey](https://aistudio.google.com/apikey) → Google hesabınla gir → **Create API key** (kart istemez)
2. `alpersec ai` → anahtarı yapıştır
3. Sor:
   - *"Ağımda kaç cihaz var, riskli olan var mı?"*
   - *"Bilgisayarımın güvenlik denetimini yap ve en kritik 3 şeyi nasıl düzelteceğimi anlat"*
   - *"Bu nmap çıktısını yorumla: ..."*
   - *"Bu metni çöz: NycreFrp{...}"*
   - *"Bana gelen şu SMS linki güvenli mi: ..."*

AI, araç çalıştırmadan önce sorar. DeepSeek de desteklenir: `alpersec ayar saglayici deepseek`.

## ⚖️ Etik kullanım

AlperSec **savunma ve eğitim** aracıdır.
- Port tarayıcı varsayılan olarak **sadece kendi ağını** (özel IP'ler) tarar. Dış hedef için `--izinli` ile yetkin olduğunu beyan etmen gerekir.
- İzin almadan başkasının sistemini taramak Türkiye'de **TCK 243-245** kapsamında suçtur.
- Yasal pratik: kendi lab'ın, CTF'ler, TryHackMe, HackTheBox, bug bounty programları.

## 🔒 Gizlilik

- Denetim ve rapor **tamamen cihazında** çalışır.
- Şifre kontrolünde sadece SHA-1 özetinin **ilk 5 karakteri** gönderilir.
- AI kullanırsan sohbetin seçtiğin sağlayıcıya (Google Gemini / DeepSeek) gider. Ücretsiz Gemini'de Google istekleri ürünlerini geliştirmek için kullanabilir.
- Ayarlar: `~/.alpersec/ayarlar.json`

## 🗺 Yol haritası

- [ ] 📱 Android APK (Termux'suz, dokunmatik arayüz)
- [ ] 🖥 Windows grafik arayüz
- [ ] Zafiyet veritabanı (CVE) eşleştirme
- [ ] Daha fazla CTF görevi ve ders
- [ ] Topluluk eklentileri

## 🤝 Katkı

Hata/öneri için [Issues](https://github.com/YasuoBey32/AlperSec/issues), yeni CTF görevi ya da ders için Pull Request aç. ⭐ vermeyi unutma!

## 📜 Lisans

[MIT](LICENSE) © 2026 Yusuf Alper
