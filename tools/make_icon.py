"""Genera el icono de Asher (assets/asher.ico) sin dependencias externas."""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "assets"
ASSETS.mkdir(parents=True, exist_ok=True)
SIZE = 1024
SCALE = 4


def render() -> Image.Image:
    size = SIZE * SCALE
    image = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)

    def s(value: float) -> int:
        return int(value * SCALE)

    # Fondo redondeado con borde sutil.
    draw.rounded_rectangle(
        [s(40), s(40), s(984), s(984)],
        radius=s(210),
        fill="#0b1424",
        outline="#1e3350",
        width=s(10),
    )
    # Escudo forense.
    shield = [
        (s(512), s(140)),
        (s(806), s(238)),
        (s(806), s(512)),
        (s(786), s(620)),
        (s(704), s(762)),
        (s(512), s(872)),
        (s(320), s(762)),
        (s(238), s(620)),
        (s(218), s(512)),
        (s(218), s(238)),
    ]
    draw.polygon(shield, fill="#101d31")
    draw.line(shield + [shield[0]], fill="#22d3ee", width=s(16), joint="curve")
    # Lente de aumento.
    draw.ellipse(
        [s(378), s(350), s(648), s(620)],
        outline="#22d3ee",
        width=s(34),
    )
    draw.arc(
        [s(400), s(372), s(626), s(598)],
        start=200,
        end=320,
        fill="#67e8f9",
        width=s(14),
    )
    draw.line(
        [(s(606), s(578)), (s(722), s(694))],
        fill="#22d3ee",
        width=s(48),
    )
    # Punto de análisis.
    draw.ellipse([s(486), s(458), s(540), s(512)], fill="#67e8f9")
    return image.resize((SIZE, SIZE), Image.Resampling.LANCZOS)


def main() -> None:
    icon = render()
    png_path = ASSETS / "asher_icon.png"
    ico_path = ASSETS / "asher.ico"
    icon.save(png_path, format="PNG")
    icon.save(
        ico_path,
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )
    print(f"Icono generado: {ico_path}")
    print(f"Vista previa PNG: {png_path}")


if __name__ == "__main__":
    main()
