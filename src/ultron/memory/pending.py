# Adapted from NousResearch/hermes-agent approval/write_approval.py @ 4f5e2f7f63027659e85e989772d64e81fc244610 (MIT, see vendor/hermes/LICENSE).
# MODIFIED for ULTRON (2026-12-19): charter v1.4 removed the pending step (notes are saved directly and corrected by chat commands), so only the
# note id function and the id pattern remain here. The file name is kept so existing imports and the Hermes provenance stay valid.
"""Note ids: first 12 hex of sha256(text). There is no pending store any more."""
from __future__ import annotations

import hashlib
import re

_ID = re.compile(r"[0-9a-f]{12}\Z")


def item_id(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]
