"""M2 provider registry (blueprint B2 mandatory step): one line per provider key behind FreeLLMAPI, no keys in the file.
A provider counts as usable only when the owner has confirmed zero cost (`zero_cost_confirmed: true`); `paid_fallback` must be "off".
`data_classes_allowed` is the PROPOSED data-class gate (public / synthetic / personal / secret): the gateway records what it would
refuse, it does not enforce it yet."""
from __future__ import annotations

import json
from pathlib import Path

FIELDS = ("provider", "free_endpoint", "billing", "free_quota", "paid_fallback", "data_retention", "last_verified", "zero_cost_confirmed", "data_classes_allowed", "allowed_models")


class RegistryError(Exception):
    pass


class Registry:
    def __init__(self, entries: list) -> None:
        self.entries = entries

    @classmethod
    def load(cls, path) -> "Registry":
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise RegistryError(f"cannot read registry: {type(e).__name__}") from None
        if not isinstance(data, list):
            raise RegistryError("registry must be a JSON list")
        for i, e in enumerate(data):
            if not isinstance(e, dict) or any(k not in e for k in FIELDS):
                raise RegistryError(f"entry {i}: missing fields {[k for k in FIELDS if not isinstance(e, dict) or k not in e]}")
            if str(e["paid_fallback"]).lower() != "off":
                raise RegistryError(f"entry {i} ({e['provider']}): paid_fallback must be 'off'")
            if not isinstance(e["zero_cost_confirmed"], bool) or not isinstance(e["data_classes_allowed"], list) \
                    or not isinstance(e["allowed_models"], list) or not all(isinstance(m, str) and m for m in e["allowed_models"]):
                raise RegistryError(f"entry {i}: bad types")
        return cls(data)

    def confirmed(self) -> list:
        return [e for e in self.entries if e["zero_cost_confirmed"]]

    def allowed_models(self) -> set:
        return {m for e in self.confirmed() for m in e["allowed_models"]}

    def allows(self, data_class: str) -> bool:
        return any(data_class in e["data_classes_allowed"] for e in self.confirmed())
