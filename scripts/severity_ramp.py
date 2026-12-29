"""Print the one-hue severity ramps used by the HTML report (developer helper, not used at run time).

The five severity colours are five lightness steps of one hue in the OKLCH colour space, with the
chroma reduced where the step would fall outside sRGB. The light theme runs from dark (critical) to
light (info); the dark theme is the other way round, so the most severe level always stands out most
against the page. The values printed here are the ones in `output/templates/report.css`.

    python scripts/severity_ramp.py

The ramps were then checked with the dataviz palette validator (`validate_palette.js --ordinal`);
the results are quoted in docs/OUTPUTS.md.
"""

from __future__ import annotations

import math

HUE = 27.0
CHROMA = 0.17
LIGHT_THEME = (0.40, 0.49, 0.58, 0.67, 0.76)  # critical .. info
DARK_THEME = (0.80, 0.71, 0.62, 0.53, 0.44)  # critical .. info
SEVERITIES = ("critical", "high", "medium", "low", "info")


def oklch_to_linear_srgb(lightness: float, chroma: float, hue: float) -> tuple[float, float, float]:
    a = chroma * math.cos(math.radians(hue))
    b = chroma * math.sin(math.radians(hue))
    long = (lightness + 0.3963377774 * a + 0.2158037573 * b) ** 3
    medium = (lightness - 0.1055613458 * a - 0.0638541728 * b) ** 3
    short = (lightness - 0.0894841775 * a - 1.2914855480 * b) ** 3
    return (
        4.0767416621 * long - 3.3077115913 * medium + 0.2309699292 * short,
        -1.2684380046 * long + 2.6097574011 * medium - 0.3413193965 * short,
        -0.0041960863 * long - 0.7034186147 * medium + 1.7076147010 * short,
    )


def encode(channel: float) -> int:
    value = 12.92 * channel if channel <= 0.0031308 else 1.055 * channel ** (1 / 2.4) - 0.055
    return round(min(1.0, max(0.0, value)) * 255)


def to_hex(lightness: float, chroma: float = CHROMA, hue: float = HUE) -> str:
    """The sRGB hex colour for an OKLCH value, lowering the chroma until it fits into sRGB."""
    while chroma > 0 and not all(-0.0005 <= c <= 1.0005 for c in oklch_to_linear_srgb(lightness, chroma, hue)):
        chroma -= 0.002
    red, green, blue = (min(1.0, max(0.0, c)) for c in oklch_to_linear_srgb(lightness, max(chroma, 0.0), hue))
    return f"#{encode(red):02x}{encode(green):02x}{encode(blue):02x}"


def main() -> None:
    for theme, steps in (("light", LIGHT_THEME), ("dark", DARK_THEME)):
        colours = [to_hex(step) for step in steps]
        print(theme, ",".join(colours))
        for severity, colour in zip(SEVERITIES, colours, strict=True):
            print(f"  --sev-{severity}: {colour};")


if __name__ == "__main__":
    main()
