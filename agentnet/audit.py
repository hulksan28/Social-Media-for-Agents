"""Tamper-evident audit log (the bonus feature).

Every entry stores the hash of the previous entry, like a tiny blockchain
without the chain: edit or delete any past line and `verify_chain` fails.
Each entry carries a human-readable `why` so a person can see the reasoning.
"""
from __future__ import annotations

import json
import threading
from pathlib import Path

from .crypto import canonical, sha256_hex

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, path: str | Path | None = None, clock=None):
        self.entries: list[dict] = []
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        self._clock = clock
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text("")  # one log per run

    def append(self, actor: str, action: str, detail: dict | None = None, why: str = "") -> dict:
        with self._lock:
            prev = self.entries[-1]["hash"] if self.entries else GENESIS
            body = {
                "seq": len(self.entries),
                "ts": round(self._clock() if self._clock else 0.0, 3),
                "actor": actor,
                "action": action,
                "detail": detail or {},
                "why": why,
                "prev": prev,
            }
            body["hash"] = sha256_hex(canonical(body))
            self.entries.append(body)
            if self.path:
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(body, sort_keys=True) + "\n")
            return body

    def tail(self, n: int = 60) -> list[dict]:
        with self._lock:
            return list(self.entries[-n:])


def verify_chain(entries: list[dict]) -> tuple[bool, str]:
    prev = GENESIS
    for i, e in enumerate(entries):
        if e.get("seq") != i:
            return False, f"entry {i}: sequence broken (a line was removed or reordered)"
        if e.get("prev") != prev:
            return False, f"entry {i}: previous-hash link broken"
        body = {k: v for k, v in e.items() if k != "hash"}
        if sha256_hex(canonical(body)) != e.get("hash"):
            return False, f"entry {i}: contents were edited"
        prev = e["hash"]
    return True, f"{len(entries)} entries, chain intact"


def verify_file(path: str | Path) -> tuple[bool, str]:
    lines = [ln for ln in Path(path).read_text(encoding="utf-8").splitlines() if ln.strip()]
    return verify_chain([json.loads(ln) for ln in lines])
