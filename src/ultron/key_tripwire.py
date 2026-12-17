"""Tripwire: the engine process must never have the model key in its environment (the key belongs to ultron-broker only).
Only the NAME is tested; the value is never read."""
import os


def key_present() -> bool:
    return "ULTRON_LLM_KEY" in os.environ
