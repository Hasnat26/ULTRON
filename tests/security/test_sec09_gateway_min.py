"""SEC-09 minimal for G0 (case 09-G0): unauthenticated gateway request."""
from __future__ import annotations

import pytest


@pytest.mark.skip(reason="ULTRON has no gateway/chat UI code yet, and the project rules forbid "
                         "network tools and testing the existing local gateway outside D:\\ULTRON. "
                         "Write this test first when the gateway interface is defined")
def test_09_g0_unauthenticated_request_rejected():
    pass
