from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT))
FIXTURES = ROOT / "fixtures"

os.environ.setdefault("PYSPARK_PYTHON", sys.executable)
