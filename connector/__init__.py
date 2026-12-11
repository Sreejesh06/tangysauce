"""
Azure AI-SPM & Agentic Runtime Governance Connector (`azure_aispm`).
"""

from __future__ import annotations

import sys
from pathlib import Path

__version__ = "0.1.0"

_PKG_DIR = str(Path(__file__).resolve().parent)
if _PKG_DIR not in sys.path:
    sys.path.insert(0, _PKG_DIR)
