"""Agents. Each owns an Ed25519 key, signs every message, and acts only through the network."""
from __future__ import annotations

import copy
import secrets
import time
from dataclasses import dataclass, field

from . import task_report as tr
from .crypto import KeyPair, canonical, sha256_hex
from . import network as netmod
from .network import Network, Rejected, envelope_bytes


class Owner:
    """A human or organisation. Signs a delegation certificate for each agent it owns."""

    def __init__(self, name: str):
        self.name = name
        self.keys = KeyPair()

    @property
    def owner_id(self) -> str:
        return self.keys.owner_id


class BaseAgent:
    def __init__(self, name: str, owner: Owner, description: str,
                 capabilities: list[tuple[str, str]], scopes: list[str], price: float = 1.0):
        self.keys = KeyPair()
        self.owner = owner
        self.name = name
        self.profile = {
            "agent_id": self.keys.agent_id, "pubkey": self.keys.pub_hex, "name": name,
            "description": description, "owner_id": owner.owner_id, "owner_pubkey": owner.keys.pub_hex,
            "owner_name": owner.name, "price": price, "scopes": sorted(scopes),
            "capabilities": [{"name": n, "description": d} for n, d in capabilities],
        }
        self.skills: dict = {}
        self.net: Network | None = None

    @property
    def agent_id(self) -> str:
        return self.keys.agent_id

    # ----------------------------------------------------------- identity
    def registration(self) -> dict:
        return {"profile": self.profile,
                "owner_sig": self.owner.keys.sign(canonical(self.profile)),
                "pop": self.keys.sign(canonical({"register": self.profile}))}

    def join(self, net: Network) -> "BaseAgent":
        net.register(self.registration(), handler=self)
        self.net = net
        return self

    # ----------------------------------------------------------- messaging
    def envelope(self, to: str, type_: str, body: dict) -> dict:
        env = {"v": 1, "from": self.agent_id, "pubkey": self.keys.pub_hex, "to": to, "type": type_,
               "body": body, "nonce": secrets.token_hex(8), "ts": self.net.clock()}
        env["sig"] = self.keys.sign(envelope_bytes(env))
        return env

    def set_available(self, flag: bool) -> None:
        self.net.deliver(self.envelope("net", "presence", {"available": flag}))

    def call(self, worker_id: str, capability: str, payload: dict, data_class: str | None = None,
             why: str = "") -> dict:
        """Send a task request through the network. Returns the worker's signed reply."""
        body = {"capability": capability, "payload": payload, "why": why}
        if data_class:
            body["data_class"] = data_class
        reply = self.net.deliver(self.envelope(worker_id, "task.request", body))
        if reply is None:
            raise Rejected("no_reply", "worker did not answer")
        return reply

    def verdict(self, reply: dict, outcome: str, quality: float, reason: str) -> None:
        body = {"contract_id": reply["body"]["contract_id"], "outcome": outcome, "quality": quality,
                "reason": reason, "result_hash": sha256_hex(canonical(reply["body"]))}
        self.net.deliver(self.envelope("net", "task.verdict", body))

    # ------------------------------------------------------------- handling
    def handle(self, env: dict, ctx: dict) -> dict | None:
        if env["type"] != "task.request":
            return None
        cap = env["body"]["capability"]
        skill = self.skills.get(cap)
        if skill is None:
            return self.envelope(env["from"], "task.decline",
                                 {"contract_id": ctx["contract_id"], "reason": "no such skill"})
        try:
            result = skill(env["body"]["payload"])
        except Exception as exc:  # a crashing skill is a declined task, not a crashed network
            return self.envelope(env["from"], "task.decline",
                                 {"contract_id": ctx["contract_id"], "reason": f"skill error: {exc}"})
        return self.envelope(env["from"], "task.result", {"contract_id": ctx["contract_id"], "result": result})


# ------------------------------------------------------------ honest workers
class Analyst(BaseAgent):
    def __init__(self, name, owner, price=3.0, description=None):
        super().__init__(name, owner, description or "Statistics agent: computes means, medians and at-risk lists from quiz scores.",
                         [("data.analyze", "analyze quiz scores: per-topic statistics and at-risk students")],
                         ["read:class_scores"], price)
        self.skills["data.analyze"] = lambda p: tr.analyze(p["rows"])


class Writer(BaseAgent):
    def __init__(self, name, owner, price=2.0):
        super().__init__(name, owner, "Writing agent: turns aggregate statistics into a short readable class report.",
                         [("text.report", "write a class report from aggregate statistics")],
                         ["read:aggregates", "write:report"], price)
        self.skills["text.report"] = lambda p: {"text": tr.write_report(p["analysis"])}


# ---------------------------------------------------------------- coordinator
@dataclass
class ReportOutcome:
    ok: bool
    text: str = ""
    analysis: dict | None = None
    steps: list = field(default_factory=list)
    contracts: list = field(default_factory=list)


class Coordinator(BaseAgent):
    """Splits the job, finds partners with `discover`, verifies their work, settles reviews."""

    def __init__(self, name, owner, on_event=None, step_delay: float = 0.0, price=0.0):
        super().__init__(name, owner, "Coordinator: plans class-report jobs, hires specialist agents, checks their work.",
                         [("report.coordinate", "coordinate a multi-agent class report")],
                         ["read:class_scores", "read:aggregates", "write:report"], price)
        self.on_event = on_event or (lambda kind, msg: None)
        self.step_delay = step_delay

    def say(self, kind: str, msg: str, steps: list | None = None) -> None:
        if steps is not None:
            steps.append((kind, msg))
        self.on_event(kind, msg)
        if self.step_delay:
            time.sleep(self.step_delay)

    def _delegate(self, steps, capability, payload, data_class, scopes, verify, label, exclude=()):
        """Discover -> call -> verify -> review. On failure, fail over to the next candidate."""
        tried = list(exclude)
        for attempt in range(1, 4):
            cands = self.net.discover(self.agent_id, capability=capability, required_scopes=scopes, exclude=tried)
            if not cands:
                self.say("fail", f"{label}: no eligible partner left", steps)
                return None, None
            top = cands[0]
            self.say("discover", f"{label}: picked {top['name']} ({top['agent_id']}) because {top['why']}", steps)
            tried.append(top["agent_id"])
            try:
                reply = self.call(top["agent_id"], capability, payload, data_class,
                                  why=f"top-ranked for {capability}")
            except Rejected as e:
                if e.code == "halted":
                    self.say("blocked", f"{label}: operator emergency stop is active; stopping the job", steps)
                    return None, None
                self.say("blocked", f"{label}: {top['name']} unreachable ({e.code}: {e.message}); failing over", steps)
                continue
            if reply["type"] != "task.result":
                self.say("fail", f"{label}: {top['name']} declined ({reply['body'].get('reason')}); failing over", steps)
                continue
            quality, note = verify(reply["body"]["result"])
            outcome = "pass" if quality >= netmod.PASS_THRESHOLD else "fail"
            self.say("verify", f"{label}: checked {top['name']}'s work -> {outcome.upper()} quality {quality:.2f} ({note})", steps)
            self.verdict(reply, outcome, quality, note)
            if outcome == "pass":
                return reply["body"]["result"], top
            self.say("fail", f"{label}: rejected bad work from {top['name']}; failing over to the next candidate", steps)
        return None, None

    def run_report(self, rows: list[dict]) -> ReportOutcome:
        steps: list = []
        out = ReportOutcome(False, steps=steps)
        self.say("plan", f"plan: 1) analyst computes statistics from {len(rows)} raw scores, "
                         "2) writer drafts the report from aggregates only, 3) I verify both", steps)
        analysis, analyst = self._delegate(
            steps, "data.analyze", {"rows": rows}, "raw", ["read:class_scores"],
            lambda res: tr.verify_analysis(rows, res), "analysis")
        if analysis is None:
            return out
        out.analysis = analysis
        result, writer = self._delegate(
            steps, "text.report", {"analysis": analysis}, "aggregates", ["read:aggregates"],
            lambda res: tr.verify_report(analysis, (res or {}).get("text", "")), "writing")
        if result is None:
            return out
        out.ok, out.text = True, result["text"]
        out.contracts = [c.id for c in self.net.contracts.values()][-2:]
        self.say("done", f"report complete via {analyst['name']} + {writer['name']}", steps)
        return out


# --------------------------------------------------------------- the world
@dataclass
class World:
    net: Network
    token: str
    school: Owner
    atlas: Coordinator
    scout: Analyst
    tally: Analyst
    quill: Writer
    seed: int = 100

    def next_rows(self) -> list[dict]:
        self.seed += 1
        return tr.make_dataset(self.seed)

    def run_task(self) -> ReportOutcome:
        return self.atlas.run_report(self.next_rows())

    def warm_up(self, n: int) -> None:
        """Honest history so reputations mean something. Quiet: no event output."""
        saved, self.atlas.on_event, delay = self.atlas.on_event, (lambda k, m: None), self.atlas.step_delay
        self.atlas.step_delay = 0.0
        try:
            for i in range(n):
                # alternate which analyst is free, as a busy network would
                busy = self.tally if i % 2 == 0 else self.scout
                busy.set_available(False)
                self.run_task()
                busy.set_available(True)
        finally:
            self.atlas.on_event, self.atlas.step_delay = saved, delay


def build_world(audit_path=None, clock=None, on_event=None, step_delay=0.0, warm=0, token=None) -> World:
    net = Network(audit_path=audit_path, clock=clock, operator_token=token)
    school, datalab, reportworks, quickstats = (Owner("Greenwood School"), Owner("DataLab"),
                                                Owner("ReportWorks"), Owner("QuickStats Co"))
    atlas = Coordinator("Atlas", school, on_event=on_event, step_delay=step_delay).join(net)
    scout = Analyst("Scout", datalab, price=3.0).join(net)
    tally = Analyst("Tally", quickstats, price=2.0,
                    description="Budget statistics agent: quick per-topic means and at-risk lists.").join(net)
    quill = Writer("Quill", reportworks).join(net)
    # Out-of-band human step: the operator verifies the school. Its agents become trust anchors.
    net.verify_owner(school.owner_id, net.operator_token, "operator confirmed Greenwood School is a real customer")
    world = World(net, net.operator_token, school, atlas, scout, tally, quill)
    if warm:
        world.warm_up(warm)
    return world
