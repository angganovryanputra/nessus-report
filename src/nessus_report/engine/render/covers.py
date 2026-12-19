"""The report cover styles: one list for the CLI, the web forms and the renderer.

Each code maps to ``templates/covers/<code>.html.j2``. Every cover takes its colours from
the client's brand colour, shows both logos, and works for host reports and the roll-up.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Cover:
    code: str
    name: str
    name_id: str
    desc: str
    desc_id: str
    uses_image: bool = False

    def label(self, lang: str) -> str:
        return self.name_id if lang == "id" else self.name

    def description(self, lang: str) -> str:
        return self.desc_id if lang == "id" else self.desc


COVER_LIST: tuple[Cover, ...] = (
    Cover("A", "Editorial", "Editorial",
          "White page, large condensed title and a brand rule down the margin.",
          "Halaman putih, judul besar yang ramping, dan garis warna brand di margin."),
    Cover("B", "Sidebar", "Kolom Samping",
          "Brand-colour column with the document details; the target sits on white.",
          "Kolom warna brand berisi detail dokumen; target tampil di area putih."),
    Cover("C", "Image header", "Header Gambar",
          "Your cover photo, or a brand pattern, across the top half of the page.",
          "Foto cover Anda, atau pola warna brand, di setengah halaman atas.", uses_image=True),
    Cover("D", "Executive dark", "Eksekutif Gelap",
          "Dark page in a deep shade of the brand colour, with a light logo strip.",
          "Halaman gelap dari warna brand yang diperdalam, dengan strip logo terang."),
    Cover("E", "Formal", "Formal",
          "Centred and framed, for board packs and audit files.",
          "Tata letak simetris berbingkai, cocok untuk laporan direksi dan berkas audit."),
    Cover("F", "Diagonal", "Diagonal",
          "Angled brand bands across the top corner; title and details below.",
          "Pita warna brand bersudut di pojok atas; judul dan detail di bawahnya."),
    Cover("G", "Split panel", "Panel Terbelah",
          "Brand-colour upper panel holds the title; findings and details below.",
          "Panel atas warna brand memuat judul; ringkasan temuan dan detail di bawahnya.",
          uses_image=True),
    Cover("H", "Executive Asymmetric", "Asimetris Eksekutif",
          "International layout: assessor header, asymmetric brand column, and dedicated Prepared For client card.",
          "Tata letak standar internasional: header konsultan, kolom brand asimetris, dan kartu Klien khusus."),
    Cover("I", "Cyber Dark Frame", "Bingkai Gelap Siber",
          "Dark framed canvas with optional cover image, issuer header, and elevated client & risk cards.",
          "Kanvas gelap berbingkai dengan foto cover opsional, header penerbit, serta kartu klien dan risiko.",
          uses_image=True),
)

COVERS: dict[str, Cover] = {c.code: c for c in COVER_LIST}
COVER_CODES: tuple[str, ...] = tuple(COVERS)
DEFAULT_COVER = "A"


def normalize_cover(value: str | None) -> str:
    """Upper-cased cover code, or the default for anything unknown."""
    code = (value or "").strip().upper()
    return code if code in COVERS else DEFAULT_COVER
