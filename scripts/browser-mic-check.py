"""Manual/headless check of the C2 mic path in a real Chrome/Edge (not part of the pytest suite: needs a browser).
Starts a ChatServer with a fake engine + a fake STT service, launches the browser headless with a fake microphone, clicks MIC twice.
Run:  .venv\\Scripts\\python.exe scripts\\browser-mic-check.py [chrome|edge]
Prints the page's view (transcript box, log lines, console/CSP errors) and what the fake STT service received (PCM length => sample rate)."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from ultron.chat_server import ChatServer  # noqa: E402
from ultron.stt.client import SttClient  # noqa: E402
from ultron.stt.service import SttService  # noqa: E402

BROWSERS = {"chrome": r"C:\Program Files\Google\Chrome\Application\chrome.exe", "edge": r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"}


class FakeEngine:
    turns: list = []

    def turn(self, text):
        self.turns.append(text)
        return {"reply": "x", "steps": [], "killed": False}

    def state(self):
        return {"state": "idle", "kill": "clear"}


def main() -> int:
    which = sys.argv[1] if len(sys.argv) > 1 else "chrome"
    got = []
    svc = SttService(lambda pcm: got.append(len(pcm)) or {"text": "hello from the fake stt", "language": "en"}, "s" * 43)
    sport = svc.start()
    eng = FakeEngine()
    srv = ChatServer(eng, token="t" * 43, stt=SttClient(sport, "s" * 43))
    port = srv.start()
    prof = ROOT / ".pytest_tmp" / "browser-profile"
    shutil.rmtree(prof, ignore_errors=True)
    b = subprocess.Popen([BROWSERS[which], "--headless=new", "--remote-debugging-port=9333", f"--user-data-dir={prof}", "--use-fake-device-for-media-stream",
                          "--use-fake-ui-for-media-stream", "--no-first-run", "--disable-extensions", "--remote-allow-origins=*", "about:blank"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        r = subprocess.run(["node", str(ROOT / "scripts" / "browser-mic-check.js"), "9333", f"http://127.0.0.1:{port}/#{'t' * 43}"], capture_output=True, text=True, timeout=90)
        print(r.stdout, r.stderr)
        secs = [n / 2 / 16000 for n in got]
        print("STT service received PCM seconds at 16 kHz:", [round(s, 2) for s in secs], "| chat turns sent by the page:", eng.turns)
        return 0
    finally:
        b.kill()
        srv.stop()
        svc.stop()
        shutil.rmtree(prof, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
