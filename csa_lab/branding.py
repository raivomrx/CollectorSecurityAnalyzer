"""Shared, self-contained branding for the Lab and offline reports."""

import base64
from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=1)
def logo_style() -> str:
    assets = Path(__file__).resolve().parents[1] / "assets"
    dark, light = (
        base64.b64encode((assets / name).read_bytes()).decode("ascii")
        for name in ("logo_tume.png", "logo_hele.png")
    )
    return f"""
    :root {{ --csa-logo: url("data:image/png;base64,{dark}"); }}
    @media screen {{
      html[data-theme="dark"] {{ --csa-logo: url("data:image/png;base64,{light}"); }}
    }}
    .csa-logo {{
      display: block;
      flex: none;
      aspect-ratio: 1;
      background: var(--csa-logo) center / contain no-repeat;
      print-color-adjust: exact;
      -webkit-print-color-adjust: exact;
    }}
    """
