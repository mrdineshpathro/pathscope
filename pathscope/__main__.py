"""Allow ``python3 -m pathscope`` as well as ``python3 path_detector.py``."""

from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
