"""Ağ araçları: yerel IP, cihaz keşfi, port tarama, servis tanıma. Saf Python, nmap gerekmez.

Güvenlik kilidi: varsayılan olarak sadece kendi ağın (özel IP aralıkları) ve localhost taranır.
Başka bir hedef için açık yetki (--izinli) gerekir.
"""

import ipaddress
import re
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor

from . import ortam

# Port → (servis, risk notu)
PORTLAR = {
    21: ("FTP", "Şifreler düz metin gider; kapat ya da SFTP kullan"),
    22: ("SSH", "Şifre yerine anahtar kullan, root girişini kapat"),
    23: ("Telnet", "Şifresiz/düz metin; hemen kapat"),
    25: ("SMTP", ""),
    53: ("DNS", ""),
    80: ("HTTP", "Yönetim paneliyse varsayılan şifreyi değiştir"),
    110: ("POP3", "Düz metin"),
    135: ("MS-RPC", "İnternete açık olmamalı"),
    139: ("NetBIOS", "İnternete açık olmamalı"),
    143: ("IMAP", "Düz metin"),
    443: ("HTTPS", ""),
    445: ("SMB", "Fidye yazılımlarının en sevdiği kapı; dışarı kapat"),
    554: ("RTSP (kamera)", "IP kamera yayını; şifre koy"),
    1433: ("MSSQL", "Veritabanı ağa açık"),
    1900: ("UPnP", "Modemde UPnP'yi kapatmayı düşün"),
    3306: ("MySQL", "Veritabanı ağa açık"),
    3389: ("RDP", "Uzak masaüstü; güçlü şifre + NLA, internete açma"),
    5000: ("UPnP/Flask", ""),
    5432: ("PostgreSQL", "Veritabanı ağa açık"),
    5555: ("ADB", "Android hata ayıklama ağa açık: telefon tamamen ele geçirilebilir!"),
    5900: ("VNC", "Uzak ekran; şifre koy"),
    6379: ("Redis", "Genelde şifresiz; ağa açma"),
    7547: ("TR-069", "Modem uzaktan yönetim"),
    8008: ("HTTP-alt", ""),
    8080: ("HTTP-proxy/panel", "Yönetim paneli olabilir"),
    8443: ("HTTPS-alt", ""),
    8888: ("HTTP-alt", ""),
    9100: ("Yazıcı", ""),
    27017: ("MongoDB", "Genelde şifresiz; ağa açma"),
}
YAYGIN = sorted(PORTLAR)
TEHLIKELI = {23, 445, 5555, 6379, 27017, 3389, 5900, 21, 135, 139}


def yerel_ip() -> str:
    """İnternete çıkan arayüzün IP'si (paket göndermez)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def yerel_ag(ip: str = None, maske: int = 24) -> ipaddress.IPv4Network:
    return ipaddress.ip_network(f"{ip or yerel_ip()}/{maske}", strict=False)


def ozel_mi(hedef: str) -> bool:
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(hedef))
        return ip.is_private or ip.is_loopback
    except (OSError, ValueError):
        return False


def izin_kontrol(hedef: str, izinli: bool = False):
    if not izinli and not ozel_mi(hedef):
        raise PermissionError(
            f"{hedef} senin yerel ağında değil. Sadece yetkin olan sistemleri tara. "
            "Yetkin varsa (kendi sunucun, bug bounty kapsamı, izinli pentest) --izinli ile çalıştır.")


def port_acik(ip: str, port: int, zaman: float = 0.6) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=zaman):
            return True
    except OSError:
        return False


def banner_al(ip: str, port: int, zaman: float = 1.5) -> str:
    """Servisin kendini tanıttığı ilk satırı okur (SSH sürümü, HTTP sunucu başlığı...)."""
    try:
        with socket.create_connection((ip, port), timeout=zaman) as s:
            s.settimeout(zaman)
            if port in (443, 8443):
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                s = ctx.wrap_socket(s, server_hostname=ip)
            if port in (80, 443, 8000, 8008, 8080, 8443, 8888, 5000):
                s.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
                veri = s.recv(1024).decode("latin-1", "replace")
                m = re.search(r"^Server:\s*(.+)$", veri, re.M | re.I)
                ilk = veri.splitlines()[0] if veri else ""
                return (m.group(1).strip() if m else ilk)[:80]
            veri = s.recv(256).decode("latin-1", "replace")
            return veri.strip().splitlines()[0][:80] if veri.strip() else ""
    except Exception:
        return ""


def port_tara(hedef: str, portlar=None, izinli=False, is_parcacigi=200, zaman=0.6, banner=True):
    """[(port, servis, banner, risk)] döndürür."""
    izin_kontrol(hedef, izinli)
    ip = socket.gethostbyname(hedef)
    portlar = list(portlar or YAYGIN)
    with ThreadPoolExecutor(min(is_parcacigi, len(portlar))) as ex:
        sonuc = list(ex.map(lambda p: (p, port_acik(ip, p, zaman)), portlar))
    acik = [p for p, a in sonuc if a]
    cikti = []
    for p in acik:
        servis, risk = PORTLAR.get(p, (_servis_adi(p), ""))
        cikti.append((p, servis, banner_al(ip, p) if banner else "", risk))
    return cikti


def _servis_adi(p):
    try:
        return socket.getservbyport(p)
    except OSError:
        return "?"


def port_araligi(metin: str):
    """'22,80,8000-8100' → liste. 'yaygin' / 'hepsi' de olur."""
    if not metin or metin == "yaygin":
        return YAYGIN
    if metin == "hepsi":
        return list(range(1, 65536))
    out = set()
    for parca in metin.split(","):
        parca = parca.strip()
        if "-" in parca:
            a, b = parca.split("-")
            out.update(range(int(a), int(b) + 1))
        elif parca:
            out.add(int(parca))
    return sorted(p for p in out if 0 < p < 65536)


def arp_tablosu() -> dict:
    """IP → MAC (işletim sisteminin bildiği cihazlar)."""
    tablo = {}
    metin = ""
    if ortam.windows():
        metin = ortam.calistir(["arp", "-a"])
    else:
        try:
            with open("/proc/net/arp", encoding="utf-8") as f:
                metin = f.read()
        except OSError:
            metin = ortam.calistir(["ip", "neigh"]) if ortam.var("ip") else ""
    for ip, mac in re.findall(r"(\d+\.\d+\.\d+\.\d+)\D+?([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})", metin):
        if not mac.lower().startswith(("00:00:00", "ff:ff", "ff-ff", "00-00-00")):
            tablo[ip] = mac.lower().replace("-", ":")
    return tablo


def isim_bul(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""


def cihaz_kesfet(ag: str = None, is_parcacigi=256):
    """Yerel ağdaki cihazları bulur: yaygın portlara dokunur + ARP tablosu.
    [(ip, mac, isim, ilk_acik_port)] döndürür."""
    net = ipaddress.ip_network(ag, strict=False) if ag else yerel_ag()
    if not net.is_private:
        raise PermissionError("Keşif sadece yerel (özel) ağlarda yapılır.")
    if net.num_addresses > 4096:
        raise ValueError("Ağ çok büyük (en fazla /20).")
    deneme = [22, 80, 443, 445, 554, 5555, 8080, 62078, 139, 53]

    def yokla(ip):
        ip = str(ip)
        for p in deneme:
            if port_acik(ip, p, 0.35):
                return ip, p
        return ip, None

    with ThreadPoolExecutor(is_parcacigi) as ex:
        sonuc = dict(ex.map(yokla, net.hosts()))
    arp = arp_tablosu()
    canli = {ip for ip, p in sonuc.items() if p} | {ip for ip in arp if ipaddress.ip_address(ip) in net}
    cikti = []
    for ip in sorted(canli, key=lambda x: ipaddress.ip_address(x)):
        cikti.append((ip, arp.get(ip, ""), isim_bul(ip), sonuc.get(ip)))
    return cikti


def ag_gecidi() -> str:
    if ortam.windows():
        m = re.search(r"Default Gateway[ .:]*([\d.]+)|Varsayılan Ağ Geçidi[ .:]*([\d.]+)", ortam.calistir(["ipconfig"]))
        return (m.group(1) or m.group(2)) if m else ""
    try:
        with open("/proc/net/route", encoding="utf-8") as f:
            for satir in f.readlines()[1:]:
                p = satir.split()
                if p[1] == "00000000":
                    return socket.inet_ntoa(bytes.fromhex(p[2])[::-1])
    except OSError:
        pass
    out = ortam.calistir(["ip", "route"]) if ortam.var("ip") else ""
    m = re.search(r"default via ([\d.]+)", out)
    return m.group(1) if m else ""


def dinleyen_portlar():
    """Bu cihazda dışarıya açık dinleyen portlar: [(port, adres, program)]."""
    out = []
    if ortam.windows():
        metin = ortam.calistir("Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,"
                               "@{n='P';e={(Get-Process -Id $_.OwningProcess -EA 0).Name}} | ConvertTo-Csv -NoTypeInformation")
        for satir in metin.splitlines()[1:]:
            p = [x.strip('"') for x in satir.split('","')]
            if len(p) >= 3 and p[1].isdigit():
                out.append((int(p[1]), p[0], p[2]))
    elif ortam.var("ss"):
        for satir in ortam.calistir(["ss", "-tlnpH"]).splitlines():
            p = satir.split()
            if len(p) >= 4:
                adr, _, port = p[3].rpartition(":")
                prog = re.search(r'"([^"]+)"', satir)
                if port.isdigit():
                    out.append((int(port), adr, prog.group(1) if prog else ""))
    else:  # Termux / eski sistem: /proc/net/tcp
        for dosya in ("/proc/net/tcp", "/proc/net/tcp6"):
            try:
                with open(dosya, encoding="utf-8") as f:
                    for satir in f.readlines()[1:]:
                        p = satir.split()
                        if p[3] == "0A":
                            adr, port = p[1].split(":")
                            out.append((int(port, 16), "0.0.0.0" if set(adr) == {"0"} else adr, ""))
            except (OSError, IndexError):
                pass
    tek = {}
    for port, adr, prog in out:
        tek.setdefault(port, (port, adr, prog))
    return sorted(tek.values())


def baglantilar():
    """Bu cihazdan dışarıya kurulu bağlantılar: [(program, uzak_ip, uzak_port, yerel_port)].
    Casus yazılım/şüpheli program hangi sunucuyla konuşuyor görmek için."""
    out = []
    if ortam.windows():
        metin = ortam.calistir("Get-NetTCPConnection -State Established | Select-Object RemoteAddress,RemotePort,LocalPort,"
                               "@{n='P';e={(Get-Process -Id $_.OwningProcess -EA 0).Name}} | ConvertTo-Csv -NoTypeInformation")
        for satir in metin.splitlines()[1:]:
            p = [x.strip('"') for x in satir.split('","')]
            if len(p) >= 4 and p[1].isdigit():
                out.append((p[3], p[0], int(p[1]), int(p[2]) if p[2].isdigit() else 0))
    elif ortam.var("ss"):
        for satir in ortam.calistir(["ss", "-tnpH", "state", "established"]).splitlines():
            p = satir.split()
            if len(p) >= 4:
                yerel, uzak = p[2], p[3]
                prog = re.search(r'"([^"]+)"', satir)
                uip, _, upt = uzak.rpartition(":")
                _, _, ypt = yerel.rpartition(":")
                if upt.isdigit():
                    out.append((prog.group(1) if prog else "?", uip.strip("[]"), int(upt), int(ypt) if ypt.isdigit() else 0))
    else:
        try:
            with open("/proc/net/tcp", encoding="utf-8") as f:
                for satir in f.readlines()[1:]:
                    p = satir.split()
                    if p[3] == "01":
                        yip, ypt = p[1].split(":")
                        uip, upt = p[2].split(":")
                        out.append(("?", socket.inet_ntoa(bytes.fromhex(uip)[::-1]), int(upt, 16), int(ypt, 16)))
        except OSError:
            pass
    return sorted({(p, i, pt, 0) for p, i, pt, _ in out if i not in ("127.0.0.1", "::1", "0.0.0.0")})


def wifi_tara():
    """Çevredeki Wi-Fi ağları: [(ssid, sinyal, güvenlik)]."""
    out = []
    if ortam.windows():
        metin = ortam.calistir(["netsh", "wlan", "show", "networks", "mode=bssid"])
        for blok in re.split(r"\n(?=SSID \d+)", metin):
            ssid = re.search(r"SSID \d+\s*:\s*(.*)", blok)
            kim = re.search(r"(?:Authentication|Kimlik doğrulama)\s*:\s*(.+)", blok)
            sin = re.search(r"(?:Signal|Sinyal)\s*:\s*(\d+)%", blok)
            if ssid:
                out.append((ssid.group(1).strip() or "(gizli)", int(sin.group(1)) if sin else 0,
                            kim.group(1).strip() if kim else "?"))
    elif ortam.var("nmcli"):
        for satir in ortam.calistir(["nmcli", "-t", "-f", "SSID,SIGNAL,SECURITY", "dev", "wifi", "list"]).splitlines():
            p = re.split(r"(?<!\\):", satir)
            if len(p) >= 3:
                out.append((p[0].replace("\\:", ":") or "(gizli)", int(p[1]) if p[1].isdigit() else 0, p[2] or "AÇIK"))
    elif ortam.var("termux-wifi-scaninfo"):
        import json as _j
        try:
            for a in _j.loads(ortam.calistir(["termux-wifi-scaninfo"])):
                guv = a.get("capabilities", "")
                out.append((a.get("ssid") or "(gizli)", min(100, max(0, 2 * (a.get("rssi", -100) + 100))),
                            "WPA3" if "SAE" in guv else "WPA2" if "WPA2" in guv else "WPA" if "WPA" in guv
                            else "WEP" if "WEP" in guv else "AÇIK"))
        except ValueError:
            pass
    return sorted(set(out), key=lambda x: -x[1])


def alt_ag(cidr: str) -> dict:
    """Subnet hesaplayıcı."""
    n = ipaddress.ip_network(cidr, strict=False)
    hostlar = n.num_addresses - (2 if n.version == 4 and n.prefixlen < 31 else 0)
    return {"ag": str(n.network_address), "maske": str(n.netmask), "onek": f"/{n.prefixlen}",
            "yayin": str(n.broadcast_address) if n.version == 4 else "-",
            "ilk": str(next(n.hosts(), n.network_address)), "son": str(list(n.hosts())[-1]) if hostlar < 70000 and hostlar > 0 else "-",
            "host_sayisi": hostlar, "joker": str(n.hostmask), "ozel": n.is_private}
