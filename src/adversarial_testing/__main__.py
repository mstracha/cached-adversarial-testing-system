"""``python -m adversarial_testing`` enters the M1 command line."""

from __future__ import annotations

import sys

from adversarial_testing.cli import main

if __name__ == "__main__":
    sys.exit(main())
