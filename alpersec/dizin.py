"""Web dizin/dosya keşfi (gobuster/dirb benzeri, küçük yerleşik liste).

AKTİF tarama: yerel ağ dışındaki hedefler için açık yetki (--izinli) ister.
Kendi siten, bug bounty kapsamı ya da izinli pentest dışında KULLANMA.
"""

import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from . import ag

LISTE = """admin administrator login wp-admin wp-login.php phpmyadmin panel yonetim yonetici cpanel dashboard
.git/HEAD .env .env.backup .htaccess .DS_Store config.php config.json backup backup.zip backup.sql db.sql dump.sql
robots.txt sitemap.xml server-status phpinfo.php info.php test test.php api api/v1 swagger swagger.json
api-docs graphql uploads upload files images static assets js css includes old dev staging beta
.well-known/security.txt crossdomain.xml readme.md README.md composer.json package.json web.config
debug console actuator actuator/health .svn/entries vendor node_modules temp tmp logs log error_log""".split()


def tara(site: str, izinli: bool = False, liste=None, is_parcacigi: int = 20):
    if "://" not in site:
        site = "https://" + site
    host = urllib.parse.urlparse(site).hostname
    ag.izin_kontrol(host, izinli)
    taban = site.rstrip("/") + "/"

    def dene(yol):
        istek = urllib.request.Request(taban + yol, method="GET", headers={"User-Agent": "AlperSec-dizin"})
        try:
            with urllib.request.urlopen(istek, timeout=8) as y:
                return yol, y.status, len(y.read(65536))
        except urllib.error.HTTPError as e:
            return yol, e.code, 0
        except Exception:
            return yol, 0, 0

    with ThreadPoolExecutor(is_parcacigi) as ex:
        sonuc = list(ex.map(dene, liste or LISTE))
    return [(y, d, b) for y, d, b in sonuc if d in (200, 204, 301, 302, 307, 401, 403)]


HASSAS = {".git/HEAD": "Kaynak kodun tamamı indirilebilir!", ".env": "Şifreler/API anahtarları açıkta!",
          ".env.backup": "Şifreler açıkta!", "backup.zip": "Yedek indirilebilir", "backup.sql": "Veritabanı yedeği açıkta!",
          "db.sql": "Veritabanı açıkta!", "dump.sql": "Veritabanı açıkta!", "phpinfo.php": "Sunucu bilgileri açıkta",
          "info.php": "Sunucu bilgileri açıkta", "server-status": "Apache durum sayfası açık", ".svn/entries": "Kaynak kod sızıyor",
          "config.json": "Ayar dosyası açıkta", ".DS_Store": "Dosya listesi sızıyor", "actuator": "Spring yönetim uç noktası"}
