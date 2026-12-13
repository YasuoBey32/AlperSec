"""Güvenlik denetimi: cihazın zayıf noktalarını bulur ve nasıl düzelteceğini söyler.

Her kontrol Bulgu listesi döndürür. Hiçbir şeyi değiştirmez, sadece okur.
"""

import os
import re
import stat
from dataclasses import dataclass, field, asdict

from . import ag, ortam


@dataclass
class Bulgu:
    seviye: str          # KRİTİK, YÜKSEK, ORTA, DÜŞÜK, BİLGİ, İYİ
    kategori: str
    baslik: str
    detay: str = ""
    cozum: str = ""

    def sozluk(self):
        return asdict(self)


PUAN = {"KRİTİK": 25, "YÜKSEK": 15, "ORTA": 7, "DÜŞÜK": 3, "BİLGİ": 0, "İYİ": 0}


def puan_hesapla(bulgular) -> int:
    return max(0, 100 - sum(PUAN.get(b.seviye, 0) for b in bulgular))


# ---------------------------------------------------------------- ortak
def ag_kontrol():
    b = []
    for port, adr, prog in ag.dinleyen_portlar():
        disa_acik = adr in ("0.0.0.0", "::", "*", "[::]") or adr.startswith(("0.0.0.0", "::"))
        if not disa_acik:
            continue
        servis, risk = ag.PORTLAR.get(port, ("", ""))
        ad = f"{port}/{servis or '?'}" + (f" ({prog})" if prog else "")
        if port in ag.TEHLIKELI:
            b.append(Bulgu("YÜKSEK", "Ağ", f"Tehlikeli port ağa açık: {ad}", risk,
                           "Kullanmıyorsan servisi kapat ya da güvenlik duvarıyla sadece güvendiğin IP'lere aç."))
        elif port < 49152:
            b.append(Bulgu("DÜŞÜK", "Ağ", f"Ağa açık port: {ad}", risk, "Gerçekten gerekli mi kontrol et."))
    if not b:
        b.append(Bulgu("İYİ", "Ağ", "Dışarıya açık riskli port yok"))
    return b


def modem_kontrol():
    b = []
    gw = ag.ag_gecidi()
    if not gw:
        return b
    acik = [p for p, *_ in ag.port_tara(gw, [23, 21, 7547, 1900, 5000, 80, 8080, 443], banner=False)]
    if 23 in acik:
        b.append(Bulgu("KRİTİK", "Modem", f"Modemde Telnet açık ({gw}:23)",
                       "Telnet şifreleri düz metin gönderir ve botnetlerin ana hedefidir.",
                       "Modem arayüzünden Telnet'i kapat, firmware'i güncelle."))
    if 21 in acik:
        b.append(Bulgu("ORTA", "Modem", f"Modemde FTP açık ({gw}:21)", "", "Kullanmıyorsan kapat."))
    if 7547 in acik:
        b.append(Bulgu("ORTA", "Modem", "TR-069 uzak yönetim portu açık", "Operatör yönetimi; eski cihazlarda istismar edildi.",
                       "Firmware güncel olsun."))
    if 80 in acik or 8080 in acik:
        b.append(Bulgu("BİLGİ", "Modem", f"Modem paneli: http://{gw}",
                       "Varsayılan 'admin/admin' şifresi hâlâ duruyorsa değiştir.",
                       "Panele gir → yönetici şifresini değiştir, WPS'i kapat, WPA2/WPA3 kullan."))
    return b


def wifi_kontrol():
    b = []
    if ortam.windows():
        metin = ortam.calistir(["netsh", "wlan", "show", "interfaces"])
        m = re.search(r"(?:Authentication|Kimlik doğrulama)\s*:\s*(.+)", metin)
        if m:
            sifreleme = m.group(1).strip()
            if re.search(r"Open|Açık|WEP", sifreleme, re.I):
                b.append(Bulgu("KRİTİK", "Wi-Fi", f"Bağlı olduğun Wi-Fi güvensiz: {sifreleme}",
                               "Ağdaki herkes trafiğini görebilir.", "WPA2/WPA3 olan bir ağa geç ya da VPN kullan."))
            else:
                b.append(Bulgu("İYİ", "Wi-Fi", f"Wi-Fi şifrelemesi: {sifreleme}"))
    elif ortam.var("nmcli"):
        metin = ortam.calistir(["nmcli", "-t", "-f", "ACTIVE,SSID,SECURITY", "dev", "wifi"])
        for satir in metin.splitlines():
            if satir.startswith(("yes:", "evet:")):
                _, ssid, guv = (satir.split(":") + ["", ""])[:3]
                if not guv or "WEP" in guv:
                    b.append(Bulgu("KRİTİK", "Wi-Fi", f"'{ssid}' ağı şifresiz/WEP", "", "WPA2/WPA3 kullan."))
                else:
                    b.append(Bulgu("İYİ", "Wi-Fi", f"'{ssid}' şifrelemesi: {guv}"))
    return b


# ---------------------------------------------------------------- Windows
def windows_kontrol():
    b = []
    ps = ortam.calistir

    fw = ps("Get-NetFirewallProfile | ForEach-Object { $_.Name + '=' + $_.Enabled }")
    kapali = [s.split("=")[0] for s in fw.splitlines() if s.endswith("False")]
    if kapali:
        b.append(Bulgu("YÜKSEK", "Windows", "Güvenlik duvarı kapalı: " + ", ".join(kapali), "",
                       "Ayarlar → Gizlilik ve güvenlik → Windows Güvenliği → Güvenlik duvarı → Aç"))
    elif "=True" in fw:
        b.append(Bulgu("İYİ", "Windows", "Güvenlik duvarı açık"))

    av = ps("$s=Get-MpComputerStatus -EA 0; if($s){'RT='+$s.RealTimeProtectionEnabled+';AGE='+$s.AntivirusSignatureAge}")
    if "RT=False" in av:
        b.append(Bulgu("KRİTİK", "Windows", "Defender gerçek zamanlı koruma kapalı", "",
                       "Windows Güvenliği → Virüs ve tehdit koruması → Gerçek zamanlı korumayı aç"))
    m = re.search(r"AGE=(\d+)", av)
    if m and int(m.group(1)) > 7:
        b.append(Bulgu("ORTA", "Windows", f"Virüs tanımları {m.group(1)} gündür güncellenmemiş", "", "Windows Update çalıştır."))
    elif "RT=True" in av:
        b.append(Bulgu("İYİ", "Windows", "Defender aktif"))

    uac = ps("(Get-ItemProperty HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System -EA 0).EnableLUA")
    if uac.strip() == "0":
        b.append(Bulgu("YÜKSEK", "Windows", "UAC (Kullanıcı Hesabı Denetimi) kapalı",
                       "Her program sormadan yönetici olur.", "Denetim Masası → Kullanıcı Hesapları → UAC ayarı"))

    rdp = ps("(Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -EA 0).fDenyTSConnections")
    if rdp.strip() == "0":
        b.append(Bulgu("ORTA", "Windows", "Uzak Masaüstü (RDP) açık", "Kaba kuvvet saldırılarının hedefi.",
                       "Kullanmıyorsan: Ayarlar → Sistem → Uzak Masaüstü → Kapat"))

    smb1 = ps("(Get-SmbServerConfiguration -EA 0).EnableSMB1Protocol")
    if smb1.strip() == "True":
        b.append(Bulgu("KRİTİK", "Windows", "SMBv1 açık", "WannaCry bu protokolden yayıldı.",
                       "Yönetici PowerShell: Set-SmbServerConfiguration -EnableSMB1Protocol $false"))

    bl = ps("(Get-BitLockerVolume -MountPoint $env:SystemDrive -EA 0).ProtectionStatus")
    if bl.strip() in ("Off", "0"):
        b.append(Bulgu("DÜŞÜK", "Windows", "Sistem diski şifreli değil (BitLocker kapalı)",
                       "Laptop çalınırsa dosyalar okunabilir.", "Destekliyorsa BitLocker / Cihaz şifrelemeyi aç."))

    guncel = ps("(Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1).InstalledOn")
    m = re.search(r"(\d{1,2})[./](\d{1,2})[./](\d{4})", guncel)
    if m:
        import datetime
        try:
            a, bb, y = int(m.group(1)), int(m.group(2)), int(m.group(3))
            try:
                tarih = datetime.date(y, a, bb)
            except ValueError:
                tarih = datetime.date(y, bb, a)
            gun = (datetime.date.today() - tarih).days
            if gun > 45:
                b.append(Bulgu("YÜKSEK", "Windows", f"Son güncelleme {gun} gün önce", "",
                               "Ayarlar → Windows Update → Güncellemeleri denetle"))
        except ValueError:
            pass

    misafir = ps("(Get-LocalUser -Name Guest,Konuk -EA 0 | Where-Object Enabled).Name")
    if misafir.strip() and "HATA" not in misafir:
        b.append(Bulgu("ORTA", "Windows", "Misafir hesabı açık", "", "Yönetici: net user Guest /active:no"))
    return b


# ---------------------------------------------------------------- Linux / Kali
def linux_kontrol():
    b = []
    sshd = _oku("/etc/ssh/sshd_config")
    if sshd:
        if re.search(r"^\s*PermitRootLogin\s+yes", sshd, re.M):
            b.append(Bulgu("YÜKSEK", "SSH", "SSH ile root girişi açık", "",
                           "/etc/ssh/sshd_config → PermitRootLogin no, sonra: sudo systemctl restart ssh"))
        if not re.search(r"^\s*PasswordAuthentication\s+no", sshd, re.M):
            b.append(Bulgu("DÜŞÜK", "SSH", "SSH şifreyle girişe izin veriyor", "",
                           "Anahtar kur (ssh-copy-id) ve PasswordAuthentication no yap."))

    if ortam.var("ufw"):
        durum = ortam.calistir(["ufw", "status"])
        if "inactive" in durum or "etkin değil" in durum:
            b.append(Bulgu("ORTA", "Linux", "UFW güvenlik duvarı kapalı", "", "sudo ufw enable"))
        elif "active" in durum:
            b.append(Bulgu("İYİ", "Linux", "UFW güvenlik duvarı açık"))

    shadow = "/etc/shadow"
    if os.path.exists(shadow):
        try:
            m = os.stat(shadow).st_mode
            if m & stat.S_IROTH:
                b.append(Bulgu("KRİTİK", "Linux", "/etc/shadow herkes tarafından okunabilir", "",
                               "sudo chmod 640 /etc/shadow"))
        except OSError:
            pass
        icerik = _oku(shadow)
        for satir in icerik.splitlines():
            p = satir.split(":")
            if len(p) > 1 and p[1] == "":
                b.append(Bulgu("KRİTİK", "Linux", f"'{p[0]}' kullanıcısının şifresi YOK", "", f"sudo passwd {p[0]}"))

    passwd = _oku("/etc/passwd")
    rootlar = [p.split(":")[0] for p in passwd.splitlines() if p.count(":") >= 3 and p.split(":")[2] == "0"]
    if len(rootlar) > 1:
        b.append(Bulgu("KRİTİK", "Linux", "Birden fazla UID 0 (root) hesabı: " + ", ".join(rootlar),
                       "Arka kapı belirtisi olabilir.", "Tanımadığın hesabı incele/sil."))

    sudoers = _oku("/etc/sudoers")
    if re.search(r"NOPASSWD\s*:\s*ALL", sudoers):
        b.append(Bulgu("ORTA", "Linux", "sudo şifresiz tam yetki veriyor (NOPASSWD: ALL)", "", "sudo visudo ile kaldır."))

    if ortam.var("apt"):
        sayi = ortam.calistir("apt list --upgradable 2>/dev/null | grep -c upgradable", 30)
        if sayi.strip().isdigit() and int(sayi) > 20:
            b.append(Bulgu("ORTA", "Linux", f"{sayi.strip()} paket güncellenmeyi bekliyor", "",
                           "sudo apt update && sudo apt full-upgrade"))

    suid_tehlikeli = {"nmap", "vim", "find", "bash", "python", "python3", "perl", "less", "awk", "env"}
    for yol in ("/usr/bin", "/bin", "/usr/local/bin"):
        try:
            for ad in os.listdir(yol):
                tam = os.path.join(yol, ad)
                if ad in suid_tehlikeli and os.stat(tam).st_mode & stat.S_ISUID:
                    b.append(Bulgu("KRİTİK", "Linux", f"SUID bitli tehlikeli program: {tam}",
                                   "Herhangi bir kullanıcı root olabilir (GTFOBins).", f"sudo chmod u-s {tam}"))
        except OSError:
            pass
    return b


# ---------------------------------------------------------------- Termux / Android
def termux_kontrol():
    b = []
    if ag.port_acik("127.0.0.1", 5555, 0.3):
        b.append(Bulgu("KRİTİK", "Android", "ADB ağ üzerinden açık (5555)",
                       "Aynı ağdaki biri telefonunu tamamen yönetebilir.",
                       "Ayarlar → Geliştirici seçenekleri → Kablosuz hata ayıklamayı kapat"))
    if ag.port_acik("127.0.0.1", 8022, 0.3):
        b.append(Bulgu("DÜŞÜK", "Termux", "Termux SSH sunucusu çalışıyor (8022)", "",
                       "Kullanmıyorsan: pkill sshd. Kullanıyorsan şifre yerine anahtar kullan."))
    surum = ortam.calistir(["getprop", "ro.build.version.release"])
    yama = ortam.calistir(["getprop", "ro.build.version.security_patch"])
    if surum and surum.split(".")[0].isdigit():
        s = int(surum.split(".")[0])
        b.append(Bulgu("YÜKSEK" if s < 11 else "BİLGİ", "Android", f"Android {surum}, güvenlik yaması {yama}",
                       "Eski Android sürümleri güvenlik güncellemesi almıyor." if s < 11 else "",
                       "Ayarlar → Yazılım güncelleme" if s < 11 else ""))
    if re.match(r"\d{4}-\d\d", yama or ""):
        import datetime
        y, a = int(yama[:4]), int(yama[5:7])
        bugun = datetime.date.today()
        ay_fark = (bugun.year - y) * 12 + bugun.month - a
        if ay_fark > 6:
            b.append(Bulgu("ORTA", "Android", f"Güvenlik yaması {ay_fark} ay eski", "", "Ayarlar → Yazılım güncelleme"))
    if ortam.calistir(["getprop", "ro.debuggable"]).strip() == "1" or ortam.var("su"):
        b.append(Bulgu("ORTA", "Android", "Cihaz root'lu ya da debuggable",
                       "Kötü amaçlı bir uygulama root alırsa her şeyi görür.", "Root yetkisi verdiğin uygulamaları denetle."))
    return b


def _oku(yol):
    try:
        with open(yol, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def tam_denetim(modem=True, ilerleme=None):
    """Bu cihaz için uygun tüm kontrolleri çalıştırır."""
    ilerleme = ilerleme or (lambda m: None)
    adimlar = [("Açık portlar", ag_kontrol), ("Wi-Fi", wifi_kontrol)]
    if modem:
        adimlar.append(("Modem", modem_kontrol))
    if ortam.windows():
        adimlar.append(("Windows ayarları", windows_kontrol))
    elif ortam.termux():
        adimlar.append(("Android / Termux", termux_kontrol))
    else:
        adimlar.append(("Linux ayarları", linux_kontrol))
    bulgular = []
    for ad, fonk in adimlar:
        ilerleme(ad)
        try:
            bulgular += fonk()
        except Exception as e:
            bulgular.append(Bulgu("BİLGİ", ad, "Kontrol yapılamadı", str(e)[:120]))
    sira = list(PUAN)
    bulgular.sort(key=lambda x: sira.index(x.seviye) if x.seviye in sira else 99)
    return bulgular
