import json
import unittest

from alpersec import ag, akademi, ai, denetim, sifre


class TestSifre(unittest.TestCase):
    def test_guc(self):
        self.assertEqual(sifre.guc("123456")["seviye"], "ÇOK ZAYIF")
        self.assertIn(sifre.guc(sifre.uret(24))["seviye"], ("GÜÇLÜ", "ÇOK GÜÇLÜ"))

    def test_hash(self):
        self.assertIn("SHA-1", sifre.hash_tani("7c4a8d09ca3762af61e59520943dc26494f8941b"))
        self.assertIn("bcrypt", sifre.hash_tani("$2b$12$" + "a" * 53))


class TestAg(unittest.TestCase):
    def test_ozel(self):
        self.assertTrue(ag.ozel_mi("192.168.1.1"))
        self.assertTrue(ag.ozel_mi("127.0.0.1"))
        self.assertFalse(ag.ozel_mi("8.8.8.8"))

    def test_kilit(self):
        with self.assertRaises(PermissionError):
            ag.izin_kontrol("8.8.8.8")
        ag.izin_kontrol("8.8.8.8", izinli=True)

    def test_aralik(self):
        self.assertEqual(ag.port_araligi("22,80,100-102"), [22, 80, 100, 101, 102])

    def test_localhost_tara(self):
        import socket, threading
        s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen()
        port = s.getsockname()[1]
        threading.Thread(target=lambda: s.accept(), daemon=True).start()
        sonuc = ag.port_tara("127.0.0.1", [port], banner=False)
        self.assertEqual(sonuc[0][0], port)
        s.close()


class TestAkademi(unittest.TestCase):
    def test_bayraklar(self):
        cozumler = ["AlperSec{b4s3_64_k0lay_d3g1l_m1}", "AlperSec{rot13_sezar_sifresi}", "AlperSec{hex_0kuyab1l1y0rum}",
                    "AlperSec{1n4r1}", "AlperSec{445}", "AlperSec{123456}", "AlperSec{kartal}",
                    "AlperSec{x0r_t3k_b4yt}", "AlperSec{jwt_imzasiz_olmaz}", "AlperSec{185.220.101.47}"]
        self.assertEqual(len(cozumler), len(akademi.GOREVLER))
        for g, c in zip(akademi.GOREVLER, cozumler):
            self.assertEqual(akademi._ozet(c), g["ozet"], g["ad"])


class TestDenetim(unittest.TestCase):
    def test_calisir(self):
        b = denetim.tam_denetim(modem=False)
        self.assertTrue(0 <= denetim.puan_hesapla(b) <= 100)


class TestAI(unittest.TestCase):
    def test_dongu(self):
        istekler = []

        def sahte(g):
            istekler.append(json.loads(json.dumps(g)))
            if len(istekler) == 1:
                return {"choices": [{"message": {"role": "assistant", "content": None, "tool_calls": [
                    {"id": "1", "type": "function", "function": {"name": "hash_tani",
                     "arguments": json.dumps({"hash": "5f4dcc3b5aa765d61d8327deb882cf99"})}}]}}]}
            return {"choices": [{"message": {"role": "assistant", "content": "MD5 bu."}}]}

        z = ai.AI({"saglayici": "gemini", "gemini_anahtari": "x"}, gonderici=sahte)
        self.assertEqual(z.sor("bu ne"), "MD5 bu.")
        self.assertEqual(istekler[0]["model"], "gemini-3.8-flash")
        self.assertEqual(istekler[1]["messages"][-1]["role"], "tool")
        self.assertIn("MD5", istekler[1]["messages"][-1]["content"])


if __name__ == "__main__":
    unittest.main()


from alpersec import exif, kodla, link, nobet  # noqa: E402


class TestYeniAraclar(unittest.TestCase):
    def test_otomatik_coz(self):
        import base64
        katman = base64.b64encode(b"416c7065725365637b6865785f306b75796162316c31793072756d7d").decode()
        self.assertEqual(kodla.otomatik(katman)[0][1], "AlperSec{hex_0kuyab1l1y0rum}")

    def test_xor_sezar(self):
        self.assertEqual(kodla.xor_kaba("6b465a4f58794f4951521a58755e194175481e535e57")[0][1], "AlperSec{x0r_t3k_b4yt}")
        self.assertEqual(kodla.sezar_kaba("NycreFrp{grfg}")[0][1], "AlperSec{test}")

    def test_jwt(self):
        r = kodla.jwt_coz("eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJhIjogMX0.")
        self.assertEqual(r["yuk"], {"a": 1})
        self.assertTrue(r["uyarilar"][0].startswith("KRİTİK"))

    def test_link(self):
        kotu = link.analiz("http://paypa1-hesap-dogrula.xyz/login", takip=False)
        iyi = link.analiz("https://www.paypal.com", takip=False)
        self.assertEqual(kotu["karar"], "TEHLİKELİ")
        self.assertEqual(iyi["risk"], 0)

    def test_nobet(self):
        import tempfile, os
        d = tempfile.mkdtemp()
        open(os.path.join(d, "a.txt"), "w").write("1")
        nobet.KLASOR = __import__("pathlib").Path(tempfile.mkdtemp())
        nobet.parmak_izi_al(d)
        open(os.path.join(d, "a.txt"), "w").write("2")
        open(os.path.join(d, "b.txt"), "w").write("x")
        r = nobet.karsilastir(d)
        self.assertEqual((r["degisen"], r["eklenen"]), (["a.txt"], ["b.txt"]))

    def test_exif(self):
        try:
            from PIL import Image
        except ImportError:
            self.skipTest("Pillow yok")
        import tempfile, os
        yol = os.path.join(tempfile.mkdtemp(), "f.jpg")
        img = Image.new("RGB", (8, 8))
        ex = Image.Exif()
        ex[0x010F] = "Samsung"
        ex[0x8825] = {1: "N", 2: (38.0, 45.0, 36.0), 3: "E", 4: (30.0, 32.0, 24.0)}
        img.save(yol, exif=ex)
        r = exif.oku(yol)
        self.assertEqual(r["Marka"], "Samsung")
        self.assertEqual(r["GPS"], (38.76, 30.54))
        self.assertEqual(exif.oku(exif.temizle(yol)), {})
