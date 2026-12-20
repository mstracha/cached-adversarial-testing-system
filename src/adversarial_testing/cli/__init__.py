"""The narrow local M1 command line.

Only the ``run`` and ``replay`` operations exist, and only the integrated in-process fake target
and mechanical oracle are reachable. See :mod:`.main` for the ordering and exit-code contract.
"""

from __future__ import annotations

from .main import (
    EXIT_EVIDENCE,
    EXIT_EXECUTION,
    EXIT_INTERNAL,
    EXIT_OK,
    EXIT_REPLAY,
    EXIT_USAGE,
    EXIT_VALIDATION,
    DocumentError,
    build_parser,
    main,
)

__all__ = [
    "EXIT_EVIDENCE",
    "EXIT_EXECUTION",
    "EXIT_INTERNAL",
    "EXIT_OK",
    "EXIT_REPLAY",
    "EXIT_USAGE",
    "EXIT_VALIDATION",
    "DocumentError",
    "build_parser",
    "main",
]
