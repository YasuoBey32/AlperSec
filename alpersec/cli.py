"""AlperSec komut satırı ve etkileşimli menü."""

import argparse
import getpass
import sys
import textwrap
import time

from . import __version__, ag, akademi, ayarlar, denetim, dizin, exif, kodla, link, nobet, ortam, rapor, sifre, web
from .renk import (banner, bilgi, bulgu, camgobegi, gri, hata, kalin, kirmizi, mor, sari, tamam,
                   uyari, yesil)


# ------------------------------------------------------------------ komutlar
def k_denetim(a):
    bilgi("Güvenlik denetimi başlıyor (sadece okur, hiçbir şeyi değiştirmez)...")
    if not ortam.yonetici():
        uyari(gri("Yönetici/root değilsin; bazı kontroller sınırlı olabilir."))
    t = time.time()
    b = denetim.tam_denetim(modem=not a.modemsiz, ilerleme=lambda m: print(gri(f"   › {m}")))
    puan = denetim.puan_hesapla(b)
    print()
    for x in b:
        bulgu(x.seviye, x.baslik, x.detay)
        if x.cozum:
            print(gri(f"{'':22}🔧 {x.cozum}"))
    renk = yesil if puan >= 80 else sari if puan >= 50 else kirmizi
    print(f"\n  {kalin('Güvenlik puanı:')} {renk(kalin(f'{puan}/100'))}   {gri(f'({time.time() - t:.1f} sn)')}")
    if a.rapor:
        yol = rapor.html_rapor(b, puan, {"Sistem": ortam.ad(), "Yerel IP": ag.yerel_ip(), "Ağ geçidi": ag.ag_gecidi()})
        tamam(f"HTML rapor: {yol}")
    else:
        print(gri("  Rapor için: alpersec denetim --rapor"))


def k_ag(a):
    net = a.ag or str(ag.yerel_ag())
    bilgi(f"{net} ağında cihazlar aranıyor... (yerel IP: {ag.yerel_ip()}, ağ geçidi: {ag.ag_gecidi() or '?'})")
    cihazlar = ag.cihaz_kesfet(net)
    print(f"\n  {kalin('IP'):<26}{kalin('MAC'):<28}{kalin('İSİM')}")
    for ip, mac, isim, port in cihazlar:
        etiket = yesil(" (sen)") if ip == ag.yerel_ip() else camgobegi(" (modem)") if ip == ag.ag_gecidi() else ""
        print(f"  {ip:<18}{mac or gri('-'):<20}{isim or gri('-')}{etiket}")
    tamam(f"{len(cihazlar)} cihaz bulundu. Tanımadığın biri varsa modem şifreni değiştir.")


def k_port(a):
    portlar = ag.port_araligi(a.portlar)
    if not ag.ozel_mi(a.hedef) and not a.izinli:
        hata(f"{a.hedef} yerel ağında değil. Sadece yetkin olan sistemleri tara.")
        print(gri("  Kendi sunucun / bug bounty kapsamı / izinli pentest ise: --izinli ekle"))
        return
    bilgi(f"{a.hedef} üzerinde {len(portlar)} port taranıyor...")
    t = time.time()
    sonuc = ag.port_tara(a.hedef, portlar, izinli=a.izinli)
    if not sonuc:
        tamam("Açık port bulunamadı.")
    for p, servis, ban, risk in sonuc:
        renk = kirmizi if p in ag.TEHLIKELI else yesil
        print(f"  {renk(f'{p}/tcp'):<20} {servis:<16} {gri(ban)}")
        if risk:
            print(gri(f"{'':22}⚠ {risk}"))
    print(gri(f"\n  {len(sonuc)} açık port · {time.time() - t:.1f} sn"))


def k_sifre(a):
    if a.uret:
        tamam(f"Rastgele şifre:  {kalin(sifre.uret(a.uzunluk))}")
        tamam(f"Parola cümlesi:  {kalin(sifre.parola_cumlesi())}")
        return
    s = a.sifre or getpass.getpass("  Şifre (ekranda görünmez): ")
    if not s:
        return
    g = sifre.guc(s)
    renk = kirmizi if "ZAYIF" in g["seviye"] else sari if g["seviye"] == "ORTA" else yesil
    print(f"\n  Güç: {renk(kalin(g['seviye']))}  ·  entropi {g['entropi']} bit  ·  kırılma süresi ≈ {g['sure']}")
    for o in g["oneriler"]:
        print(gri(f"   • {o}"))
    try:
        n = sifre.sizinti_sayisi(s)
        if n:
            hata(f"Bu şifre veri sızıntılarında {kirmizi(kalin(f'{n:,}'.replace(',', '.')))} kez görülmüş! Hemen değiştir.")
        else:
            tamam("Bilinen sızıntılarda yok.")
        print(gri("  (Şifren internete gönderilmedi: sadece SHA-1 özetinin ilk 5 karakteri kullanıldı.)"))
    except Exception as e:
        uyari(f"Sızıntı kontrolü yapılamadı: {e}")


def k_hash(a):
    turler = sifre.hash_tani(a.deger)
    if turler != ["Bilinmiyor"]:
        tamam("Olası tür: " + ", ".join(turler))
        if "MD5 veya NTLM" in turler or "SHA-1" in turler:
            print(gri("  Kırmak için (kendi lab'ında): hashcat -m 0 hash.txt rockyou.txt  |  john --format=raw-md5 hash.txt"))
    else:
        bilgi("Hash gibi görünmüyor; özetleri hesaplıyorum:")
        for ad, h in sifre.hash_hesapla(a.deger).items():
            print(f"  {ad:<8} {h}")


def k_web(a):
    bilgi(f"{a.site} kontrol ediliyor (pasif, tek istek)...")
    try:
        r = web.baslik_kontrol(a.site)
        harf_renk = yesil if r["harf"].startswith("A") else sari if r["harf"] in "BC" else kirmizi
        print(f"\n  {kalin('Not:')} {harf_renk(kalin(r['harf']))} ({r['not']}/100)  ·  {r['url']}  ·  HTTP {r['durum']}")
        for sev, aciklama in r["eksik"]:
            bulgu(sev, aciklama)
        for k, v in r["sizinti"].items():
            bulgu("DÜŞÜK", f"Sürüm bilgisi sızıyor: {k}: {v}")
        for c in r["zayif_cerez"]:
            bulgu("ORTA", f"Çerez Secure/HttpOnly değil: {c}")
    except Exception as e:
        hata(f"Başlıklar alınamadı: {e}")
    try:
        s = web.ssl_kontrol(a.site)
        renk = kirmizi if s["kalan_gun"] < 14 else sari if s["kalan_gun"] < 30 else yesil
        print(f"\n  SSL: {s['tls']} · {s['veren']} · bitiş {s['bitis']} ({renk(str(s['kalan_gun']) + ' gün')})")
    except Exception as e:
        bulgu("YÜKSEK", "SSL/TLS sorunu", str(e)[:100])


def k_altalan(a):
    bilgi(f"{a.alan} için sertifika kayıtları okunuyor (crt.sh, pasif)...")
    try:
        liste = web.alt_alanlar(a.alan)
    except Exception as e:
        hata(f"crt.sh'a ulaşılamadı: {e}")
        return
    for x in liste:
        print(f"  {x}")
    tamam(f"{len(liste)} alt alan adı.")


def k_ip(a):
    try:
        r = web.ip_bilgi(a.ip or "")
        for k in ("ip", "hostname", "city", "region", "country", "org"):
            if r.get(k):
                print(f"  {k:<10} {r[k]}")
    except Exception as e:
        hata(str(e))


def k_coz(a):
    metin = " ".join(a.metin) if a.metin else input("  Metin: ").strip()
    if a.sezar:
        for k, s, _ in kodla.sezar_kaba(metin)[:8]:
            print(f"  ROT{k:<3} {s}")
        return
    if a.xor:
        for k, s, _ in kodla.xor_kaba(metin):
            print(f"  0x{k:02x}  {s!r}")
        return
    if a.tur:
        try:
            print(f"  {kodla.kodla(a.tur, metin) if a.kodla else kodla.coz(a.tur, metin)}")
        except Exception as e:
            hata(f"Çözülemedi: {e}")
        return
    sonuc = kodla.otomatik(metin)
    if not sonuc:
        uyari("Otomatik çözülemedi. Dene: --sezar, --xor ya da -t <tür>  (" + ", ".join(kodla.KODLAMALAR) + ")")
    for yol, s in sonuc:
        isaret = yesil(" 🚩") if kodla.bayrak_mi(s) else ""
        print(f"  {gri(' → '.join(yol))}{isaret}\n    {kalin(s)}")


def k_jwt(a):
    try:
        r = kodla.jwt_coz(a.token)
    except Exception as e:
        return hata(str(e))
    import json as _j
    print(camgobegi("  Başlık:") + " " + _j.dumps(r["baslik"], ensure_ascii=False))
    print(camgobegi("  Yük:") + "\n" + textwrap.indent(_j.dumps(r["yuk"], ensure_ascii=False, indent=2), "    "))
    for u in r["uyarilar"]:
        (hata if u.startswith("KRİTİK") else bilgi)(u)


def k_link(a):
    r = link.analiz(a.url, takip=not a.tiklama)
    renk = kirmizi if r["risk"] >= 50 else sari if r["risk"] >= 25 else yesil
    print(f"\n  {renk(kalin(r['karar']))}  risk {renk(str(r['risk']))}/100  ·  {r['alan']}")
    for p, n in r["nedenler"]:
        print(f"   {sari('+' + str(p)):<14} {n}")
    if r["son_adres"] != r["url"]:
        print(gri(f"   Gerçek hedef: {r['son_adres']}"))
    if not r["nedenler"]:
        tamam("Bilinen oltalama işareti yok. Yine de şifreni sadece resmi uygulamadan gir.")


def k_foto(a):
    try:
        bilgi_ = exif.oku(a.dosya)
    except Exception as e:
        return hata(str(e))
    if not bilgi_:
        tamam("Fotoğrafta meta veri yok, paylaşmak güvenli.")
    for k, v in bilgi_.items():
        print(f"  {k:<14} {kirmizi(str(v)) if k in ('GPS', 'Harita') else v}")
    if "GPS" in bilgi_:
        uyari(kirmizi("Bu fotoğraf çekildiği yerin KONUMUNU içeriyor!"))
    if a.temizle or ("GPS" in bilgi_ and input(sari("  Temiz kopya oluşturulsun mu? [E/h] ")).strip().lower() in ("", "e", "evet")):
        tamam(f"Temiz kopya: {exif.temizle(a.dosya)}")


def k_dns(a):
    for tur, kayitlar in web.tum_dns(a.alan).items():
        for k in kayitlar:
            print(f"  {camgobegi(tur):<16} {k}")


def k_mail(a):
    r = web.mail_guvenlik(a.alan)
    bilgi(f"{r['alan']} adına sahte mail atılabilir mi?")
    for sev, m in r["bulgular"]:
        bulgu(sev, m)
    for k in r["spf"]:
        print(gri(f"   SPF:   {k}"))
    for k in r["dmarc"]:
        print(gri(f"   DMARC: {k}"))


def k_whois(a):
    try:
        r = web.whois(a.alan)
    except Exception as e:
        return hata(f"Whois alınamadı: {e}")
    for k, v in r.items():
        print(f"  {k:<12} {', '.join(v) if isinstance(v, list) else v}")


def k_baglanti(a):
    liste = ag.baglantilar()
    if not liste:
        return tamam("Dışarıya açık bağlantı yok (ya da görmek için yönetici/root gerekiyor).")
    print(f"  {kalin('PROGRAM'):<30}{kalin('UZAK ADRES'):<36}{kalin('İSİM')}")
    for prog, ip, port, _ in sorted(liste):
        isim = ag.isim_bul(ip) if a.isim else ""
        print(f"  {prog[:22]:<22}{ip + ':' + str(port):<28}{gri(isim)}")
    tamam(f"{len(liste)} bağlantı. Tanımadığın bir program varsa: alpersec ip <uzak-ip>")


def k_wifi(a):
    liste = ag.wifi_tara()
    if not liste:
        return uyari("Wi-Fi taranamadı (Termux'ta: pkg install termux-api + Termux:API uygulaması).")
    for ssid, sinyal, guv in liste:
        renk = kirmizi if any(x in guv.upper() for x in ("AÇIK", "OPEN", "WEP")) else yesil
        print(f"  {ssid[:28]:<30}{'▮' * (sinyal // 20):<6}{sinyal:>3}%  {renk(guv)}")


def k_subnet(a):
    for k, v in ag.alt_ag(a.cidr).items():
        print(f"  {k:<12} {v}")


def k_nobet(a):
    if a.kaydet:
        n = nobet.parmak_izi_al(a.klasor)
        return tamam(f"{n} dosyanın parmak izi alındı. Sonra kontrol: alpersec nobet {a.klasor}")
    try:
        r = nobet.karsilastir(a.klasor)
    except FileNotFoundError as e:
        return hata(str(e))
    bilgi(f"{r['tarih']} tarihinden beri:")
    for f in r["eklenen"]:
        print(f"  {yesil('+ EKLENDİ ')} {f}")
    for f in r["silinen"]:
        print(f"  {kirmizi('- SİLİNDİ  ')} {f}")
    for f in r["degisen"]:
        print(f"  {sari('~ DEĞİŞTİ ')} {f}")
    if not any((r["eklenen"], r["silinen"], r["degisen"])):
        tamam("Hiçbir şey değişmemiş.")


def k_dizin(a):
    host = a.site.split("://")[-1].split("/")[0]
    if not ag.ozel_mi(host) and not a.izinli:
        hata(f"{host} yerel ağında değil. Dizin taraması AKTİF bir taramadır.")
        return print(gri("  Kendi siten / bug bounty kapsamı / izinli pentest ise: --izinli ekle"))
    bilgi(f"{a.site} üzerinde {len(dizin.LISTE)} yol deneniyor...")
    for yol, durum, boy in dizin.tara(a.site, izinli=a.izinli):
        renk = yesil if durum == 200 else sari if durum in (401, 403) else camgobegi
        not_ = dizin.HASSAS.get(yol, "") if durum == 200 else ""
        print(f"  {renk(str(durum))}  /{yol:<28}{gri(f'{boy} B')}  {kirmizi(not_)}")


def k_ai(a):
    from .ai import AI
    ayar = ayarlar.yukle()
    if not (ayar.get("gemini_anahtari") or ayar.get("deepseek_anahtari")):
        uyari("AI için ücretsiz Gemini anahtarı gerekiyor (1 dakika):")
        print("   1. https://aistudio.google.com/apikey → Google hesabınla gir → Create API key")
        anahtar = input("   2. Anahtarı buraya yapıştır: ").strip()
        if not anahtar:
            return
        ayar["gemini_anahtari"] = anahtar
        ayar["saglayici"] = "gemini"
        ayarlar.kaydet(ayar)

    def onay(soru):
        if not ayar.get("komut_onayi", True) and "yetkin" not in soru:
            return True
        return input(sari(f"\n  ? {soru} [e/H] ")).strip().lower() in ("e", "evet", "y", "yes")

    zeka = AI(ayar, onay=onay, olay=lambda t, m: print(gri(f"   ⚙ {m}")))

    def cevapla(soru):
        try:
            print(camgobegi("\n  AlperSec AI › ") + textwrap.indent(zeka.sor(soru), "  ").lstrip() + "\n")
        except Exception as e:
            hata(str(e))

    if a.soru:
        return cevapla(" ".join(a.soru))
    print(mor("\n  AlperSec AI hazır. Sor: 'ağımı tara', 'bu nmap çıktısını yorumla', 'SQL injection nedir'..."))
    print(gri("  Çıkmak için: q   ·   Yeni sohbet: /yeni\n"))
    while True:
        try:
            soru = input(yesil("  sen › ")).strip()
        except (EOFError, KeyboardInterrupt):
            print(); break
        if soru.lower() in ("q", "çık", "cik", "exit"):
            break
        if soru == "/yeni":
            zeka.sifirla(); tamam("Yeni sohbet."); continue
        if soru:
            cevapla(soru)


def k_akademi(a):
    i = akademi.ilerleme()
    while True:
        print(kalin("\n  📚 AlperSec Akademi — Dersler"))
        for n, (ad, _) in enumerate(akademi.DERSLER, 1):
            isaret = yesil("✓") if n - 1 in i["okunan"] else " "
            print(f"   {isaret} {n:>2}. {ad}")
        sec = input(gri("\n  Ders no (çıkış: Enter): ")).strip()
        if not sec.isdigit() or not 1 <= int(sec) <= len(akademi.DERSLER):
            return
        ad, metin = akademi.DERSLER[int(sec) - 1]
        print(f"\n  {camgobegi(kalin(ad))}\n" + textwrap.indent(metin, "  "))
        akademi.ders_okundu(int(sec) - 1)
        i = akademi.ilerleme()
        input(gri("\n  Devam için Enter..."))


def k_ctf(a):
    while True:
        i = akademi.ilerleme()
        puan = akademi.toplam_puan()
        print(kalin(f"\n  🚩 AlperSec CTF — {puan} puan · rütbe: {akademi.rutbe(puan)}"))
        for n, g in enumerate(akademi.GOREVLER, 1):
            durum = yesil("✓") if n - 1 in i["cozulen"] else " "
            print(f"   {durum} {n:>2}. {g['ad']:<20} {gri(g['kategori']):<24} {'★' * g['zorluk']:<4} {g['puan']} p")
        sec = input(gri("\n  Görev no (çıkış: Enter): ")).strip()
        if not sec.isdigit() or not 1 <= int(sec) <= len(akademi.GOREVLER):
            return
        no = int(sec) - 1
        g = akademi.GOREVLER[no]
        print(f"\n  {camgobegi(kalin(g['ad']))}\n" + textwrap.indent(g["soru"], "  "))
        while True:
            c = input(gri("\n  Bayrak (ipucu: ?, geri: Enter): ")).strip()
            if not c:
                break
            if c == "?":
                print(sari("  💡 " + g["ipucu"])); continue
            if akademi.bayrak_dene(no, c):
                tamam(yesil(kalin(f"Doğru! +{g['puan']} puan")))
                break
            hata("Yanlış bayrak, tekrar dene.")


def k_ayar(a):
    ayar = ayarlar.yukle()
    eslesme = {"gemini": "gemini_anahtari", "deepseek": "deepseek_anahtari", "saglayici": "saglayici",
               "model": "gemini_model", "komut-onayi": "komut_onayi"}
    if not a.anahtar:
        for k, v in ayar.items():
            gizli = "anahtari" in k and v
            print(f"  {k:<20} {(v[:6] + '…') if gizli else v}")
        print(gri(f"\n  Dosya: {ayarlar.DOSYA}"))
        return
    k = eslesme.get(a.anahtar, a.anahtar)
    v = a.deger
    if k == "komut_onayi":
        v = v.lower() in ("1", "acik", "açık", "evet", "true", "on")
    ayar[k] = v
    ayarlar.kaydet(ayar)
    tamam(f"{k} kaydedildi.")


def k_guncelle(a):
    import json
    import urllib.request
    try:
        with urllib.request.urlopen("https://api.github.com/repos/YasuoBey32/AlperSec/releases/latest", timeout=10) as y:
            son = json.loads(y.read().decode())["tag_name"].lstrip("v")
        if son != __version__:
            uyari(f"Yeni sürüm var: {son} (sende {__version__})")
            print(gri("  Kali/Linux/Termux: cd AlperSec && git pull   ·   pip: pip install -U git+https://github.com/YasuoBey32/AlperSec"))
        else:
            tamam(f"Güncelsin (v{__version__}).")
    except Exception as e:
        hata(f"Kontrol edilemedi: {e}")


# ------------------------------------------------------------------ menü
MENU = [
    ("🛡  Güvenlik denetimi (cihazını tara, puan al)", lambda: k_denetim(_ns(rapor=True, modemsiz=False))),
    ("📡 Ağımdaki cihazları bul", lambda: k_ag(_ns(ag=None))),
    ("🔍 Port tara", lambda: k_port(_ns(hedef=input("  Hedef IP/alan: ").strip() or ag.ag_gecidi(),
                                         portlar=input("  Portlar (Enter=yaygın, 1-1024, hepsi): ").strip() or "yaygin",
                                         izinli=False))),
    ("🔑 Şifre sızdı mı? / güçlü mü?", lambda: k_sifre(_ns(uret=False, sifre=None, uzunluk=20))),
    ("🎲 Güçlü şifre üret", lambda: k_sifre(_ns(uret=True, sifre=None, uzunluk=20))),
    ("🌐 Web sitesi güvenlik notu", lambda: k_web(_ns(site=input("  Site: ").strip()))),
    ("🕵  Alt alan adı bul (OSINT)", lambda: k_altalan(_ns(alan=input("  Alan adı: ").strip()))),
    ("#️⃣  Hash tanı / hesapla", lambda: k_hash(_ns(deger=input("  Hash ya da metin: ").strip()))),
    ("🧩 CTF çözücü (base64, hex, rot, mors... otomatik)", lambda: k_coz(_ns(metin=None, sezar=False, xor=False, tur=None, kodla=False))),
    ("🎫 JWT çöz", lambda: k_jwt(_ns(token=input("  JWT: ").strip()))),
    ("🎣 Link oltalama mı?", lambda: k_link(_ns(url=input("  Link: ").strip(), tiklama=False))),
    ("📸 Fotoğrafta konum var mı? (EXIF)", lambda: k_foto(_ns(dosya=input("  Fotoğraf yolu: ").strip().strip('"'), temizle=False))),
    ("✉  Mail sahteciliği kontrolü (SPF/DMARC)", lambda: k_mail(_ns(alan=input("  Alan adı: ").strip()))),
    ("📇 Whois + DNS", lambda: (lambda x: (k_whois(_ns(alan=x)), print(), k_dns(_ns(alan=x))))(input("  Alan adı: ").strip())),
    ("👁  Casus bağlantı izleyici", lambda: k_baglanti(_ns(isim=True))),
    ("📶 Çevredeki Wi-Fi ağları", lambda: k_wifi(_ns())),
    ("🗂  Dosya nöbetçisi", lambda: k_nobet(_ns(klasor=input("  Klasör: ").strip().strip('"'),
                                              kaydet=input("  Parmak izi al (k) / karşılaştır (Enter): ").strip().lower() == "k"))),
    ("🚪 Web dizin tarayıcı (izinli)", lambda: k_dizin(_ns(site=input("  Site: ").strip(), izinli=False))),
    ("🧮 Subnet hesapla", lambda: k_subnet(_ns(cidr=input("  CIDR (ör. 192.168.1.0/24): ").strip()))),
    ("🤖 AlperSec AI (hacker asistanı)", lambda: k_ai(_ns(soru=None))),
    ("📚 Akademi (dersler)", lambda: k_akademi(_ns())),
    ("🚩 CTF görevleri", lambda: k_ctf(_ns())),
    ("⚙  Ayarlar", lambda: k_ayar(_ns(anahtar=None, deger=None))),
]


def _ns(**k):
    return argparse.Namespace(**k)


def menu():
    banner(__version__, ortam.ad())
    while True:
        print()
        for n, (ad, _) in enumerate(MENU, 1):
            print(f"  {camgobegi(f'{n:>2}')}  {ad}")
        print(f"  {camgobegi(' 0')}  Çıkış")
        try:
            sec = input(yesil("\n  alpersec › ")).strip()
        except (EOFError, KeyboardInterrupt):
            print(); return
        if sec in ("0", "q", ""):
            return
        if sec.isdigit() and 1 <= int(sec) <= len(MENU):
            try:
                MENU[int(sec) - 1][1]()
            except KeyboardInterrupt:
                print(); uyari("İptal edildi.")
            except Exception as e:
                hata(str(e))


def main(argv=None):
    p = argparse.ArgumentParser(prog="alpersec", description="AlperSec — yapay zekalı güvenlik aracı. "
                                "Argümansız çalıştırırsan menü açılır.")
    p.add_argument("-v", "--surum", action="version", version=f"AlperSec {__version__}")
    alt = p.add_subparsers(dest="komut")

    s = alt.add_parser("denetim", help="cihazının güvenlik denetimi")
    s.add_argument("--rapor", action="store_true", help="HTML rapor üret")
    s.add_argument("--modemsiz", action="store_true", help="modemi tarama")
    s.set_defaults(f=k_denetim)

    s = alt.add_parser("ag", help="yerel ağdaki cihazları bul")
    s.add_argument("ag", nargs="?", help="ör. 192.168.1.0/24")
    s.set_defaults(f=k_ag)

    s = alt.add_parser("port", help="port tara")
    s.add_argument("hedef")
    s.add_argument("-p", "--portlar", default="yaygin", help="yaygin | hepsi | 22,80,8000-8100")
    s.add_argument("--izinli", action="store_true", help="yerel ağ dışı hedef için: yetkim var")
    s.set_defaults(f=k_port)

    s = alt.add_parser("sifre", help="şifre sızıntı/güç kontrolü ya da üretimi")
    s.add_argument("sifre", nargs="?")
    s.add_argument("-u", "--uret", action="store_true")
    s.add_argument("-n", "--uzunluk", type=int, default=20)
    s.set_defaults(f=k_sifre)

    s = alt.add_parser("hash", help="hash türünü tanı")
    s.add_argument("deger")
    s.set_defaults(f=k_hash)

    s = alt.add_parser("web", help="site güvenlik başlıkları + SSL")
    s.add_argument("site")
    s.set_defaults(f=k_web)

    s = alt.add_parser("altalan", help="alt alan adları (crt.sh)")
    s.add_argument("alan")
    s.set_defaults(f=k_altalan)

    s = alt.add_parser("ip", help="IP bilgisi (boşsa senin genel IP'n)")
    s.add_argument("ip", nargs="?")
    s.set_defaults(f=k_ip)

    s = alt.add_parser("ai", help="AlperSec AI asistanı")
    s.add_argument("soru", nargs="*")
    s.set_defaults(f=k_ai)

    s = alt.add_parser("coz", help="CTF çözücü: kodlamaları otomatik çözer")
    s.add_argument("metin", nargs="*")
    s.add_argument("-t", "--tur", choices=list(kodla.KODLAMALAR), help="belirli tür")
    s.add_argument("-k", "--kodla", action="store_true", help="çözmek yerine kodla")
    s.add_argument("--sezar", action="store_true", help="26 Sezar kaydırmasını dene")
    s.add_argument("--xor", action="store_true", help="tek bayt XOR kaba kuvvet")
    s.set_defaults(f=k_coz)

    s = alt.add_parser("jwt", help="JWT token çöz ve zayıflıklarını göster")
    s.add_argument("token")
    s.set_defaults(f=k_jwt)

    s = alt.add_parser("link", help="linkin oltalama riski")
    s.add_argument("url")
    s.add_argument("--tiklama", action="store_true", help="adrese hiç istek atma")
    s.set_defaults(f=k_link)

    s = alt.add_parser("foto", help="fotoğraftaki EXIF/GPS bilgisi")
    s.add_argument("dosya")
    s.add_argument("--temizle", action="store_true")
    s.set_defaults(f=k_foto)

    for ad, fonk, yardim in (("dns", k_dns, "tüm DNS kayıtları"), ("mail", k_mail, "SPF/DMARC/DKIM sahtecilik kontrolü"),
                             ("whois", k_whois, "alan adı kayıt bilgisi (RDAP)")):
        s = alt.add_parser(ad, help=yardim)
        s.add_argument("alan")
        s.set_defaults(f=fonk)

    s = alt.add_parser("baglanti", help="dışarıya kurulu bağlantılar (casus yazılım avı)")
    s.add_argument("--isim", action="store_true", help="uzak IP'lerin isimlerini çöz")
    s.set_defaults(f=k_baglanti)

    alt.add_parser("wifi", help="çevredeki Wi-Fi ağları").set_defaults(f=k_wifi)

    s = alt.add_parser("subnet", help="subnet hesaplayıcı")
    s.add_argument("cidr")
    s.set_defaults(f=k_subnet)

    s = alt.add_parser("nobet", help="klasör bütünlük nöbetçisi")
    s.add_argument("klasor")
    s.add_argument("--kaydet", action="store_true", help="parmak izi al")
    s.set_defaults(f=k_nobet)

    s = alt.add_parser("dizin", help="web dizin keşfi (aktif, izin ister)")
    s.add_argument("site")
    s.add_argument("--izinli", action="store_true")
    s.set_defaults(f=k_dizin)

    alt.add_parser("akademi", help="dersler").set_defaults(f=k_akademi)
    alt.add_parser("ctf", help="CTF görevleri").set_defaults(f=k_ctf)
    alt.add_parser("guncelle", help="yeni sürüm var mı").set_defaults(f=k_guncelle)

    s = alt.add_parser("ayar", help="ayarları göster/değiştir: alpersec ayar gemini <ANAHTAR>")
    s.add_argument("anahtar", nargs="?")
    s.add_argument("deger", nargs="?", default="")
    s.set_defaults(f=k_ayar)

    a = p.parse_args(argv)
    if not a.komut:
        return menu()
    try:
        a.f(a)
    except KeyboardInterrupt:
        print(); uyari("İptal edildi.")
    except PermissionError as e:
        hata(str(e))


if __name__ == "__main__":
    sys.exit(main())
