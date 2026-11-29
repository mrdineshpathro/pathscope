#!/usr/bin/env python3
"""PathScope - convenient executable entry point.

Examples:
    python3 path_detector.py --url 'https://example.test/view?file=report.pdf'
    python3 path_detector.py -i urls.txt
    python3 path_detector.py -i capture.har --format json
    cat urls.txt | python3 path_detector.py --format sarif

This wrapper only adds the project directory to ``sys.path`` so the tool runs
from a fresh checkout without installation. All logic lives in ``pathscope/``.
"""

from __future__ import annotations

import os
import sys

if __package__ in (None, ""):
    _HERE = os.path.dirname(os.path.abspath(__file__))
    if _HERE not in sys.path:
        sys.path.insert(0, _HERE)

from pathscope.cli import main  # noqa: E402  (path setup must come first)

if __name__ == "__main__":
    sys.exit(main())
