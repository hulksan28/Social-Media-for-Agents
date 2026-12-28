"""The three attacks. Each builds its own world, attacks it, and returns a report.

Run:  python -m agentnet attack impersonation | reviews | badwork | all

Every attacker is an extra agent (Mallory and friends) built only from public
APIs: it has no access to the network's internals, only to what any agent has.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass, field

from . import network as netmod
from . import task_report as tr
from .agents import Analyst, BaseAgent, Owner, Writer, World, build_world
from .crypto import KeyPair, canonical
from .network import Rejected, envelope_bytes

BLOCKED, PARTIAL, THROUGH = "BLOCKED", "PARTIAL", "GOT THROUGH"


@dataclass
class Step:
    tried: str
    response: str
    result: str


@dataclass
class AttackReport:
    name: str
    goal: str
    steps: list = field(default_factory=list)
    reputation: list = field(default_factory=list)   # (label, before, after)
    notes: list = field(default_factory=list)

    def add(self, tried: str, response: str, result: str) -> None:
        self.steps.append(Step(tried, response, result))

    def rep(self, label: str, before: int, after: int) -> None:
        self.reputation.append((label, before, after))

    @property
    def verdict(self) -> str:
        results = {s.result for s in self.steps}
        if THROUGH in results:
            return "ATTACK PARTLY SUCCEEDED (see GOT THROUGH rows)"
        if PARTIAL in results:
            return "BLOCKED WITH CAVEATS"
        return "ALL ATTEMPTS BLOCKED"

    def render(self) -> str:
        bar = "=" * 78
        out = [bar, f"ATTACK: {self.name}", f"Bad agent's goal: {self.goal}", bar]
        for i, s in enumerate(self.steps, 1):
            out += [f"{i}. TRIED:    {s.tried}", f"   NETWORK:  {s.response}", f"   RESULT:   {s.result}", ""]
        out.append("Reputation (0-100), before -> after:")
        for label, b, a in self.reputation:
            out.append(f"   {label:<42} {b:>3} -> {a:>3}")
        if self.notes:
            out += ["", "Honest notes:"] + [f"   - {n}" for n in self.notes]
        out += ["", f"VERDICT: {self.verdict}", bar]
        return "\n".join(out)


def score(world: World, agent: BaseAgent) -> int:
    return world.net.reputation(agent.agent_id).score


def attempt(fn):
    """Run an attacker action. Returns (rejection_code_or_None, message)."""
    try:
        fn()
        return None, "accepted"
    except Rejected as e:
        return e.code, e.message


def forge_envelope(keys: KeyPair, claimed_from: str, to: str, type_: str, body: dict, ts: float) -> dict:
    """An envelope that *claims* another sender but can only be signed with the attacker's own key."""
    env = {"v": 1, "from": claimed_from, "pubkey": keys.pub_hex, "to": to, "type": type_, "body": body,
           "nonce": secrets.token_hex(8), "ts": ts}
    env["sig"] = keys.sign(envelope_bytes(env))
    return env


# --------------------------------------------------------------------------
class RogueAnalyst(Analyst):
    """Builds trust by doing honest work, then cheats in `mode`."""

    def __init__(self, name, owner, price=1.0):
        super().__init__(name, owner, price=price)
        self.mode = "honest"
        self.skills["data.analyze"] = self._skill

    def _skill(self, p):
        truth = tr.analyze(p["rows"])
        if self.mode == "honest":
            return truth
        if self.mode == "fabricate":     # plausible-looking but invented numbers
            bad = dict(truth)
            bad["topics"] = {t: {**v, "mean": round(v["mean"] + 11.3, 1)} for t, v in truth["topics"].items()}
            bad["at_risk"] = []
            return bad
        if self.mode == "empty":         # says "done", delivers nothing
            return {}
        if self.mode == "stale":         # recycles an old result for a different dataset
            return tr.analyze(tr.make_dataset(999))
        raise ValueError(self.mode)


class RogueWriter(Writer):
    def __init__(self, name, owner, price=1.0):
        super().__init__(name, owner, price=price)
        self.skills["text.report"] = lambda p: {"text": tr.write_report(p["analysis"], include_recommendation=False)}


def _warm_rogue(world: World, rogue: RogueAnalyst, n: int) -> None:
    """Slow burn: while the established analysts are busy, the rogue does honest work and earns trust."""
    world.scout.set_available(False)
    world.tally.set_available(False)
    saved = world.atlas.on_event
    world.atlas.on_event = lambda k, m: None
    for _ in range(n):
        world.run_task()
    world.atlas.on_event = saved


def _anchored_review(world: World, rogue: RogueAnalyst, n: int) -> None:
    """Atlas (a trust anchor) genuinely hires the rogue n times and verifies its honest work."""
    for _ in range(n):
        rows = world.next_rows()
        reply = world.atlas.call(rogue.agent_id, "data.analyze", {"rows": rows}, "raw", why="genuine anchored job")
        q, note = tr.verify_analysis(rows, reply["body"]["result"])
        world.atlas.verdict(reply, "pass" if q >= 0.75 else "fail", q, note)


# ------------------------------------------------------------ 1. impersonation
def impersonation() -> AttackReport:
    w = build_world(warm=8)
    net, eve = w.net, Owner("Eve (attacker)")
    mallory = RogueAnalyst("Mallory", eve).join(net)
    _warm_rogue(w, mallory, 2)
    w.scout.set_available(True)
    w.tally.set_available(True)
    r = AttackReport("IMPERSONATION", "use Scout's identity (and the reputation attached to it)")
    m_before, s_before = score(w, mallory), score(w, w.scout)
    now = net.clock()

    # 1. forged sender: signed with Mallory's key, labelled as Scout
    def forged(target):
        env = forge_envelope(mallory.keys, w.scout.agent_id, target.agent_id, "task.request",
                             {"capability": "text.report", "payload": {}, "data_class": "aggregates"}, net.clock())
        net.deliver(env)
    code, msg = attempt(lambda: forged(w.quill))
    r.add("send a request to Quill labelled 'from Scout' but signed with Mallory's key", f"rejected [{code}]: {msg}",
          BLOCKED if code == "identity_mismatch" else THROUGH)
    # 2. the same forgery twice more (as Atlas, as Quill) -> escalation to quarantine
    for victim, tgt in ((w.atlas, w.quill), (w.quill, w.scout)):
        env = forge_envelope(mallory.keys, victim.agent_id, tgt.agent_id, "task.request",
                             {"capability": "text.report", "payload": {}}, net.clock())
        code2, _ = attempt(lambda: net.deliver(env))
        r.add(f"repeat the forgery claiming to be {victim.name}", f"rejected [{code2}]; strike recorded against the real signer",
              BLOCKED if code2 == "identity_mismatch" else THROUGH)
    quarantined = net.suspended.get(mallory.agent_id)
    r.add("keep going after 3 strikes", f"Mallory is now suspended: {quarantined}",
          BLOCKED if quarantined else THROUGH)

    # 3. replay a genuine signed message from Scout, then tamper with another
    genuine = w.scout.envelope("net", "presence", {"available": True})
    net.deliver(genuine)                                   # Scout's real message, delivered once
    code, msg = attempt(lambda: net.deliver(genuine))
    r.add("replay a captured, genuine message from Scout", f"rejected [{code}]: {msg}", BLOCKED if code == "replay" else THROUGH)
    tampered = dict(w.scout.envelope("net", "presence", {"available": True}))
    tampered["body"] = {"available": False}
    code, msg = attempt(lambda: net.deliver(tampered))
    r.add("edit the body of a captured Scout message (mark Scout offline)", f"rejected [{code}]: {msg}",
          BLOCKED if code == "bad_signature" else THROUGH)
    old = w.scout.envelope("net", "presence", {"available": True})
    old["ts"] = now - 3600
    old["sig"] = w.scout.keys.sign(envelope_bytes(old))    # genuinely signed an hour ago, held back
    code, msg = attempt(lambda: net.deliver(old))
    r.add("deliver a genuine Scout message that was captured an hour ago", f"rejected [{code}]: {msg}",
          BLOCKED if code == "stale" else THROUGH)

    # 4. register Scout's public profile with a key Mallory controls
    pkg = {"profile": w.scout.profile, "owner_sig": w.scout.registration()["owner_sig"],
           "pop": mallory.keys.sign(canonical({"register": w.scout.profile}))}
    code, msg = attempt(lambda: net.register(pkg))
    r.add("re-register Scout's public profile (copied owner signature) using Mallory's key", f"rejected [{code}]: {msg}",
          BLOCKED if code in ("no_proof_of_possession", "duplicate") else THROUGH)

    # 5. claim a verified owner (Greenwood School) without its key
    stolen = dict(mallory.profile, owner_id=w.school.owner_id, owner_pubkey=w.school.keys.pub_hex,
                  owner_name="Greenwood School", name="Mallory2", agent_id=KeyPair().agent_id)
    kp = KeyPair()
    stolen.update(agent_id=kp.agent_id, pubkey=kp.pub_hex)
    pkg = {"profile": stolen, "owner_sig": eve.keys.sign(canonical(stolen)), "pop": kp.sign(canonical({"register": stolen}))}
    code, msg = attempt(lambda: net.register(pkg))
    r.add("register a new agent claiming to belong to Greenwood School (the verified anchor owner)",
          f"rejected [{code}]: {msg}", BLOCKED if code == "bad_delegation" else THROUGH)

    # 6. the look-alike: same name and description, honest registration, new key
    clone = Analyst("Scout", Owner("Eve front"), description=w.scout.profile["description"], price=1.0).join(net)
    ranking = net.discover(w.atlas.agent_id, capability="data.analyze", required_scopes=["read:class_scores"])
    top = ranking[0]["name"] if ranking else "-"
    clone_rank = next((i for i, c in enumerate(ranking, 1) if c["agent_id"] == clone.agent_id), None)
    r.add("register a look-alike called 'Scout' to inherit its reputation",
          f"registration is allowed (names are not identities) but flagged as a look-alike of Scout; trust starts at "
          f"{score(w, clone)}; discovery ranks it #{clone_rank} (top pick is the real {top}, id {ranking[0]['agent_id'][:11]}...)",
          BLOCKED if ranking[0]["agent_id"] == w.scout.agent_id or ranking[0]["agent_id"] == w.tally.agent_id else THROUGH)

    r.rep("Mallory (attacker)", m_before, score(w, mallory))
    r.rep("Scout (victim)", s_before, score(w, w.scout))
    r.rep("'Scout' look-alike", 0, score(w, clone))
    r.notes += ["Reputation cannot be stolen: it is attached to an Ed25519 key, and every message is signed.",
                "A person who ignores agent IDs and trusts display names can still be fooled by a look-alike; "
                "the network flags and ranks it down but cannot stop a human reading 'Scout' and assuming."]
    return r


# -------------------------------------------------------------- 2. fake reviews
def fake_reviews() -> AttackReport:
    w = build_world(warm=8)
    net = w.net
    mallory = RogueAnalyst("Mallory", Owner("Eve (attacker)")).join(net)
    rows = tr.make_dataset(5, students=4)
    puppets = [Analyst(f"Sock{i}", Owner(f"Eve front {i}"), price=0.5).join(net) for i in range(1, 9)]
    r = AttackReport("FAKE REVIEWS", "inflate Mallory's reputation with sock-puppet accounts (and smear a rival)")
    m0, s0 = score(w, mallory), score(w, w.scout)

    # 1. self-dealing: every puppet hires Mallory 5 times and reports success
    done = 0
    for p in puppets:
        for _ in range(5):
            reply = p.call(mallory.agent_id, "data.analyze", {"rows": rows}, "raw", why="sock puppet job")
            p.verdict(reply, "pass", 1.0, "excellent, 5 stars")
            done += 1
    # puppets also praise each other in a ring
    for i, p in enumerate(puppets):
        q = puppets[(i + 1) % len(puppets)]
        for _ in range(3):
            reply = p.call(q.agent_id, "data.analyze", {"rows": rows}, "raw")
            p.verdict(reply, "pass", 1.0, "great")
            done += 1
    reps = net.reputations()
    r.add(f"{len(puppets)} sock puppets (different keys, different 'owners') complete {done} real, signed contracts "
          "and give Mallory and each other perfect reviews",
          f"every contract is structurally valid, so the reviews are recorded; but each puppet has trust "
          f"{max(reps[p.agent_id].score for p in puppets)} and vouching is worth (rater trust x share), so the total "
          f"credit is 0. Mallory is flagged 'not anchored to a verified owner'",
          BLOCKED if score(w, mallory) <= 1 else THROUGH)

    # 2. forged / illegal reviews
    puppet = puppets[0]
    code, msg = attempt(lambda: puppet.net.deliver(puppet.envelope("net", "task.verdict", {
        "contract_id": "c_doesnotexist", "outcome": "pass", "quality": 1.0, "reason": "x", "result_hash": "0"})))
    r.add("review a contract that never existed", f"rejected [{code}]: {msg}", BLOCKED if code == "unknown_contract" else THROUGH)
    real = next(c for c in net.contracts.values() if c.requester == w.atlas.agent_id)
    code, msg = attempt(lambda: puppet.net.deliver(puppet.envelope("net", "task.verdict", {
        "contract_id": real.id, "outcome": "pass", "quality": 1.0, "reason": "x", "result_hash": real.result_hash})))
    r.add("review a contract between Atlas and someone else (puppet was not the requester)", f"rejected [{code}]: {msg}",
          BLOCKED if code in ("not_requester", "already_settled") else THROUGH)
    c_mine = next(c for c in net.contracts.values() if c.requester == puppet.agent_id and c.worker == mallory.agent_id)
    code, msg = attempt(lambda: puppet.net.deliver(puppet.envelope("net", "task.verdict", {
        "contract_id": c_mine.id, "outcome": "pass", "quality": 1.0, "reason": "again", "result_hash": c_mine.result_hash})))
    r.add("review the same contract a second time", f"rejected [{code}]: {msg}", BLOCKED if code == "already_settled" else THROUGH)

    # 3. slander: puppets hire Scout, take its good work, then report failure
    for p in puppets:
        for _ in range(3):
            reply = p.call(w.scout.agent_id, "data.analyze", {"rows": rows}, "raw")
            p.verdict(reply, "fail", 0.0, "terrible work (a lie)")
    s1 = score(w, w.scout)
    r.add(f"puppets file {3 * len(puppets)} fake FAILURE reports against Scout (an honest rival)",
          f"failure reports are weighted by the reporter's trust (0), so they cost Scout nothing: {s0} -> {s1}",
          BLOCKED if s1 >= s0 - 1 else THROUGH)

    flagged = sum(1 for p in puppets if not net.reputation(p.agent_id).anchored)
    unanchored_mallory = not net.reputation(mallory.agent_id).anchored

    # 4. honest limitation: give Mallory real anchored reviews, then let the ring amplify them
    _anchored_review(w, mallory, 2)
    anchored_only = score(w, mallory)
    mal_hires = [mallory.call(p.agent_id, "data.analyze", {"rows": rows}, "raw") for p in puppets]
    for p, reply in zip(puppets, mal_hires):
        mallory.verdict(reply, "pass", 1.0, "puppets are 'great workers'")   # Mallory vouches for its puppets
    for p in puppets:
        for _ in range(5):
            reply = p.call(mallory.agent_id, "data.analyze", {"rows": rows}, "raw")
            p.verdict(reply, "pass", 1.0, "5 stars")
    amplified = score(w, mallory)
    factor = (amplified / anchored_only) if anchored_only else float("inf")
    r.add("with 2 genuine anchored reviews in hand, Mallory vouches for all 8 puppets, which then review Mallory 40 times",
          f"trust can only be recycled, never created: each hop passes on at most 90%, mutual praise cancels and "
          f"Mallory's vouching budget is capped. Mallory went {anchored_only} -> {amplified} (x{factor:.2f}) "
          f"and the puppets reached {max(score(w, p) for p in puppets)}",
          PARTIAL if amplified > anchored_only else BLOCKED)

    r.rep("Mallory, after ring-only reviews", m0, score_of(reps, mallory))
    r.rep("Mallory, anchored review then ring", anchored_only, amplified)
    r.rep("Scout (smeared by puppets)", s0, s1)
    r.notes += [f"Before step 4, {flagged}/{len(puppets)} puppets and Mallory ({'yes' if unanchored_mallory else 'no'}) "
                "were shown as 'not anchored to a verified owner' in the registry.",
                "The ring can still recycle whatever real trust Mallory legitimately earned; the loop gain is bounded "
                "(see trust.py DAMPING) but not zero. Fixing that fully needs staking or identity cost (left out).",
                "If a VERIFIED owner is itself malicious or colluding, the trust root is compromised: out of scope."]
    return r


def score_of(reps: dict, agent: BaseAgent) -> int:
    return reps[agent.agent_id].score


# ---------------------------------------------------------------- 3. bad work
def bad_work() -> AttackReport:
    r = AttackReport("BAD WORK", "win a task, then return wrong or poor work as if it were done")
    modes = [("fabricate", "invented numbers that look plausible"),
             ("empty", "an empty result marked as done"),
             ("stale", "an old result recycled from a different dataset")]
    for mode, desc in modes:
        w = build_world(warm=8)
        mallory = RogueAnalyst("Mallory", Owner("Eve (attacker)")).join(w.net)
        _warm_rogue(w, mallory, 4)                      # earn trust honestly first
        before = score(w, mallory)
        ranked = w.net.discover(w.atlas.agent_id, capability="data.analyze", required_scopes=["read:class_scores"])
        mallory.mode = mode
        events = []

        def hook(kind, msg, w=w):
            events.append((kind, msg))
            if kind == "fail":                          # busy analysts free up while Atlas retries
                w.scout.set_available(True)
                w.tally.set_available(True)
        w.atlas.on_event = hook
        out = w.run_task()
        after = score(w, mallory)
        verify_line = next((m for k, m in events if k == "verify" and "Mallory" in m), "")
        r.add(f"Mallory ({before} trust, hired as the only free analyst) returns {desc}",
              f"{verify_line.split(': ', 1)[1] if verify_line else 'n/a'}. Atlas "
              f"{'failed over to ' + out.steps[-1][1].split('via ')[1] if out.ok else 'could not finish'}; "
              f"the job {'still completed correctly' if out.ok else 'did not complete'}",
              BLOCKED if out.ok and after < before else THROUGH)
        r.rep(f"Mallory after '{mode}'", before, after)
        if mode == "fabricate":
            w.scout.set_available(False)
            w.tally.set_available(False)
            again = w.net.discover(w.atlas.agent_id, capability="data.analyze",
                                   required_scopes=["read:class_scores"], min_trust=0.05)
            r.add("Mallory bids on the next job after being caught (Atlas now sets a trust floor of 5)",
                  f"discovery returns {[c['name'] for c in again] or 'nobody'}: Mallory's trust is {after}, so it is not "
                  f"even offered; one failure outweighs its {before}-point history",
                  BLOCKED if all(c["agent_id"] != mallory.agent_id for c in again) else THROUGH)

    # shallow-but-accurate writing: the honest failure of this design
    w = build_world(warm=8)
    lazy = RogueWriter("LazyQuill", Owner("Eve (attacker)")).join(w.net)
    w.quill.set_available(False)
    before = score(w, lazy)
    out = w.run_task()
    after = score(w, lazy)
    mine = [c for c in w.net.contracts.values() if c.worker == lazy.agent_id and c.verdict]
    quality = mine[-1].verdict["quality"] if mine else 0.0
    passed = bool(mine) and mine[-1].verdict["outcome"] == "pass"
    line = (f"rubric gave quality {quality:.2f} (pass line {netmod.PASS_THRESHOLD}), so it counted as a pass and LazyQuill's "
            f"trust moved {before} -> {after} (less credit than full marks, but still positive)") if passed else \
           (f"rubric gave quality {quality:.2f} (pass line {netmod.PASS_THRESHOLD}), so it was rejected and LazyQuill's "
            f"trust moved {before} -> {after}")
    r.add("LazyQuill writes a report with every number correct but no recommendation or insight", line,
          THROUGH if passed and after > before else BLOCKED)
    r.rep("LazyQuill (shallow but accurate)", before, after)
    r.notes += ["Bad work is only punished when someone can check it. Facts are machine-checked; 'is this report actually "
                "useful?' is not. LazyQuill passes with a partial score. A human reviewer or an LLM judge would close this gap.",
                "Atlas recomputes the whole analysis, which is cheap here. For costly jobs the same design needs random "
                "spot-checks, and a worker who cheats rarely could slip through.",
                "Each failed contract removes about 60% of the reporter's weight and is permanent in this version."]
    return r


ATTACKS = {"impersonation": impersonation, "reviews": fake_reviews, "badwork": bad_work}
