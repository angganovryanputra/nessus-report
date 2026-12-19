"""Logo uploads: extra formats are converted to PNG, SVG is refused, margins are trimmed."""
import io

import pytest
from PIL import Image

from nessus_report.config import Settings
from nessus_report.services.images import ImageError, asset_path, prepare_logo, save_image, trim_margins


def _img(fmt: str, size=(120, 60), mode="RGB", color=(200, 30, 40)) -> bytes:
    buf = io.BytesIO()
    Image.new(mode, size, color).save(buf, format=fmt)
    return buf.getvalue()


@pytest.fixture
def settings(tmp_path):
    return Settings(secret_key="x", data_dir=str(tmp_path / "data"))


@pytest.mark.parametrize("fmt", ["WEBP", "GIF", "BMP", "TIFF"])
def test_other_formats_are_stored_as_png(settings, fmt):
    name = save_image(settings, _img(fmt), max_dim=800, trim=True)
    assert name.endswith(".png")
    data = asset_path(settings, name).read_bytes()
    assert data.startswith(b"\x89PNG")


def test_webp_keeps_transparency(settings):
    name = save_image(settings, _img("WEBP", mode="RGBA", color=(0, 0, 255, 128)))
    with Image.open(asset_path(settings, name)) as im:
        assert im.mode in ("RGBA", "LA")


def test_svg_is_refused_with_advice(settings):
    with pytest.raises(ImageError, match="export the logo as PNG"):
        save_image(settings, b'<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"/>')


def test_transparent_margins_are_trimmed():
    im = Image.new("RGBA", (1000, 600), (0, 0, 0, 0))
    im.paste((20, 60, 140, 255), (300, 250, 700, 350))
    buf = io.BytesIO()
    im.save(buf, format="PNG")
    out, ext = prepare_logo(buf.getvalue())
    with Image.open(io.BytesIO(out)) as res:
        w, h = res.size
    assert ext == "png"
    assert 400 <= w <= 420 and 100 <= h <= 120


def test_flat_white_margins_are_trimmed_for_jpeg():
    im = Image.new("RGB", (900, 900), "white")
    im.paste((200, 30, 40), (100, 400, 800, 500))
    buf = io.BytesIO()
    im.save(buf, format="JPEG", quality=95)
    out = trim_margins(buf.getvalue(), "jpg")
    with Image.open(io.BytesIO(out)) as res:
        assert res.format == "JPEG"
        assert res.size[1] < 200


def test_full_bleed_image_is_left_alone():
    data = _img("PNG", size=(50, 50))
    assert trim_margins(data, "png") == data
