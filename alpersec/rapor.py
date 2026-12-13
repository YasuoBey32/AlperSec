"""Denetim sonuçlarından tek dosyalık, karanlık temalı HTML rapor üretir."""

import html
from datetime import datetime
from pathlib import Path

from . import __version__, ortam

RENK = {"KRİTİK": "#ff4d6d", "YÜKSEK": "#ff8c42", "ORTA": "#ffd166", "DÜŞÜK": "#4cc9f0", "BİLGİ": "#8d99ae", "İYİ": "#06d6a0"}


def html_rapor(bulgular, puan: int, ek: dict = None, dosya: str = None) -> str:
    ek = ek or {}
    e = html.escape
    sayac = {}
    for b in bulgular:
        sayac[b.seviye] = sayac.get(b.seviye, 0) + 1
    puan_renk = "#06d6a0" if puan >= 80 else "#ffd166" if puan >= 50 else "#ff4d6d"
    kartlar = "".join(
        f'<div class="b" style="border-left-color:{RENK.get(b.seviye, "#888")}">'
        f'<span class="s" style="background:{RENK.get(b.seviye, "#888")}">{e(b.seviye)}</span>'
        f'<span class="k">{e(b.kategori)}</span><h3>{e(b.baslik)}</h3>'
        + (f"<p>{e(b.detay)}</p>" if b.detay else "")
        + (f'<p class="c">🔧 {e(b.cozum)}</p>' if b.cozum else "") + "</div>"
        for b in bulgular)
    ozet = "".join(f'<span class="chip" style="color:{RENK[s]}">{s}: {n}</span>' for s, n in sayac.items() if s in RENK)
    ekler = "".join(f"<tr><td>{e(str(k))}</td><td>{e(str(v))}</td></tr>" for k, v in ek.items())
    sayfa = f"""<!doctype html><html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>AlperSec Raporu</title>
<style>
body{{background:#0b0f17;color:#e6edf3;font-family:system-ui,Segoe UI,Roboto,sans-serif;margin:0;padding:24px;max-width:900px;margin:auto}}
h1{{font-family:monospace;color:#00e5a0;margin:0}} .alt{{color:#8b949e;margin:4px 0 24px}}
.puan{{display:flex;align-items:center;gap:24px;background:#111826;border-radius:16px;padding:20px;margin-bottom:20px}}
.daire{{width:110px;height:110px;border-radius:50%;display:grid;place-items:center;font-size:38px;font-weight:800;
border:8px solid {puan_renk};color:{puan_renk}}}
.chip{{display:inline-block;background:#0b0f17;border-radius:20px;padding:4px 12px;margin:3px;font-weight:600;font-size:13px}}
.b{{background:#111826;border-left:5px solid;border-radius:12px;padding:14px 16px;margin:10px 0}}
.b h3{{margin:8px 0 4px;font-size:16px}} .b p{{margin:4px 0;color:#c9d1d9}} .c{{color:#00e5a0!important}}
.s{{color:#0b0f17;font-weight:800;font-size:11px;border-radius:6px;padding:2px 8px}} .k{{color:#8b949e;font-size:12px;margin-left:8px}}
table{{width:100%;border-collapse:collapse;background:#111826;border-radius:12px;overflow:hidden;margin-top:20px}}
td{{padding:8px 12px;border-bottom:1px solid #1f2937}} footer{{color:#8b949e;font-size:12px;margin-top:30px;text-align:center}}
</style></head><body>
<h1>⚡ AlperSec Güvenlik Raporu</h1>
<div class="alt">{e(ortam.ad())} · {datetime.now().strftime('%d.%m.%Y %H:%M')} · AlperSec v{__version__}</div>
<div class="puan"><div class="daire">{puan}</div><div><b>Güvenlik puanı / 100</b><br>{ozet}</div></div>
{kartlar}
{f'<table>{ekler}</table>' if ekler else ''}
<footer>github.com/YasuoBey32/AlperSec · Bu rapor sadece bu cihazda oluşturuldu, hiçbir yere gönderilmedi.</footer>
</body></html>"""
    yol = Path(dosya or f"alpersec-rapor-{datetime.now():%Y%m%d-%H%M}.html")
    yol.write_text(sayfa, encoding="utf-8")
    return str(yol.resolve())
