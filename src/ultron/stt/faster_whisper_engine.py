# Adapted from RealtimeSTT a0ecb7b, Apache-2.0, modified by ULTRON (faster_whisper_engine.py: CPU int8 and local files only; no batching, prompt or word timestamps)
"""faster-whisper on CPU, int8, from a local model folder only (never downloads; a missing folder is an error, not a fallback)."""
from __future__ import annotations

import time
from importlib import import_module
from pathlib import Path

from .engine_base import TranscriptionEngineError, TranscriptionInfo, TranscriptionResult


class FasterWhisperEngine:
    def __init__(self, model_dir: str) -> None:
        try:
            fw = import_module("faster_whisper")
        except ModuleNotFoundError as exc:
            raise TranscriptionEngineError("faster-whisper is not installed in this Python") from exc
        t0 = time.perf_counter()
        self.model = fw.WhisperModel(model_size_or_path=model_dir, device="cpu", compute_type="int8", local_files_only=True)
        self.load_seconds = round(time.perf_counter() - t0, 2)

    def transcribe(self, audio, language=None) -> TranscriptionResult:
        segments, info = self.model.transcribe(audio, language=language or None, beam_size=1, vad_filter=True)
        text = " ".join(s.text for s in segments).strip()
        return TranscriptionResult(text=text, info=TranscriptionInfo(language=getattr(info, "language", None),
                                                                     language_probability=getattr(info, "language_probability", 0.0)))


def make_engine(model_dir: str) -> FasterWhisperEngine:
    if not Path(model_dir).is_dir():
        raise TranscriptionEngineError("model folder not found (the service never downloads a model)")
    return FasterWhisperEngine(str(model_dir))
