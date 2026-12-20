from __future__ import annotations

import os
from pathlib import Path


def vigil_home() -> Path:
    home = Path(os.environ.get("VIGIL_HOME", Path.home() / ".vigil"))
    home.mkdir(parents=True, exist_ok=True)
    return home
