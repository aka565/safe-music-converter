"""Standalone entry script for launching the desktop GUI."""

from __future__ import annotations

import sys
from pathlib import Path

from safe_music_converter.gui import launch_gui

if __name__ == "__main__":
    launch_gui(initial_inputs=[Path(arg) for arg in sys.argv[1:]])
