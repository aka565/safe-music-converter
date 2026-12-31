"""Package module entry point (`python -m safe_music_converter`)."""

from __future__ import annotations

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
