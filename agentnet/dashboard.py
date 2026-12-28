"""Human-control dashboard: see what agents did and why, stop any of them at any time.

Local only (127.0.0.1). Mutating endpoints need the operator token, which is
printed at startup inside the URL *fragment* (never sent to the server or logged).
"""
from __future__ import annotations

import json
import threading
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .agents import build_world
from .attacks import ATTACKS
from .network import Rejected

HTML = (Path(__file__).parent / "dashboard.html").read_text(encoding="utf-8")


class State:
    def __init__(self, slow: float):
        self.feed: deque = deque(maxlen=200)
        self.seq = 0
        self.attack_output: dict[str, str] = {}
        self.busy = threading.Lock()
        Path("logs").mkdir(exist_ok=True)
        self.world = build_world(audit_path="logs/dashboard_audit.jsonl", warm=6, step_delay=slow,
                                 on_event=self.event)

    def event(self, kind: str, msg: str) -> None:
        self.seq += 1
        self.feed.append({"seq": self.seq, "kind": kind, "msg": msg})

    def run_task(self) -> bool:
        if not self.busy.acquire(blocking=False):
            return False

        def work():
            try:
                self.event("task", "---- new report job ----")
                out = self.world.run_task()
                self.event("task", "RESULT: " + (out.text if out.ok else "job failed, see feed"))
            finally:
                self.busy.release()
        threading.Thread(target=work, daemon=True).start()
        return True

    def run_attack(self, name: str) -> None:
        def work():
            self.attack_output[name] = "running..."
            self.attack_output[name] = ATTACKS[name]().render()
        threading.Thread(target=work, daemon=True).start()


def make_handler(state: State):
    net = state.world.net

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # keep the console readable
            pass

        def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/":
                return self._send(200, HTML.encode(), "text/html; charset=utf-8")
            if self.path == "/api/state":
                snap = net.snapshot()
                snap.update(feed=list(state.feed), attacks=state.attack_output, running=state.busy.locked())
                return self._send(200, json.dumps(snap).encode())
            self._send(404, b'{"error":"not found"}')

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0) or 0)
            try:
                data = json.loads(self.rfile.read(length) or b"{}")
            except ValueError:
                return self._send(400, b'{"error":"bad json"}')
            tok = self.headers.get("X-Operator-Token", "")
            try:
                if self.path == "/api/suspend":
                    net.suspend(data["agent_id"], tok, "operator pressed stop in the dashboard")
                elif self.path == "/api/resume":
                    net.resume(data["agent_id"], tok)
                elif self.path == "/api/halt":
                    net.halt_all(tok)
                elif self.path == "/api/resume_all":
                    net.resume_all(tok)
                elif self.path == "/api/run_task":
                    net._check_operator(tok)
                    if not state.run_task():
                        return self._send(409, b'{"error":"a job is already running"}')
                elif self.path.startswith("/api/attack/"):
                    net._check_operator(tok)
                    name = self.path.rsplit("/", 1)[1]
                    if name not in ATTACKS:
                        return self._send(404, b'{"error":"unknown attack"}')
                    state.run_attack(name)
                else:
                    return self._send(404, b'{"error":"not found"}')
            except Rejected as e:
                return self._send(403, json.dumps({"error": e.message}).encode())
            except KeyError:
                return self._send(400, b'{"error":"missing field"}')
            self._send(200, b'{"ok":true}')

    return H


def serve(port: int = 8765, slow: float = 1.0) -> None:
    state = State(slow)
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(state))
    print(f"AgentNet dashboard: http://127.0.0.1:{port}/#token={state.world.token}", flush=True)
    print("Open that exact URL (the token after # stays in your browser). Ctrl+C to stop.", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nbye")
