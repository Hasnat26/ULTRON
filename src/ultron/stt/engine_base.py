# Adapted from RealtimeSTT a0ecb7b, Apache-2.0, modified by ULTRON (subset of transcription_engines/base.py: result types only; see vendor/realtimestt/LICENSE, NOTICE)
"""Result types for the speech-to-text engine (kept the same shape as RealtimeSTT's, so the adapted engine stays comparable)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Optional


@dataclass
class TranscriptionInfo:
    language: Optional[str] = None
    language_probability: float = 0.0


@dataclass
class TranscriptionResult:
    text: str
    info: TranscriptionInfo = field(default_factory=TranscriptionInfo)
    metadata: Dict[str, Any] = field(default_factory=dict)


class TranscriptionEngineError(RuntimeError):
    pass
