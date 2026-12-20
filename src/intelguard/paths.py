from __future__ import annotations

import os
from pathlib import Path


def intelguard_home() -> Path:
    home = Path(os.environ.get("INTELGUARD_HOME", Path.home() / ".intelguard"))
    home.mkdir(parents=True, exist_ok=True)
    return home
