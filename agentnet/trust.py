"""Reputation engine.

Core idea: **you can only be as trusted as the agents who vouch for you, and a
voucher's influence is conserved.**

* Trust flows from *anchors* (agents whose owner a human operator verified).
* A rater's verdict about a worker moves trust from rater to worker, scaled by
  the rater's own trust. A rater with trust 0 contributes exactly 0.
* A rater has a vouching budget of 1: splitting reviews across many
  accounts does not create more influence.
* Repeat reviews from the same rater have diminishing returns.
* Failures hurt more than successes help, and only count in proportion to the
  trust of whoever reports them (so puppets cannot slander honest agents).

Everything is recomputed from the evidence list, so a score is always
explainable and nothing is stored that cannot be re-derived.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

VERIFIED_BASE = 1.0      # trust of an agent whose owner the operator verified
DAMPING = 0.90           # each hop passes on at most 90% -> total trust is bounded
SUPPORT_DECAY = 0.70     # each extra success from the SAME rater is worth less
PENALTY_DECAY = 0.40     # one failure removes 60% of that rater's weight
STRIKE_DECAY = 0.50      # each security strike halves what is left
ITERATIONS = 60


def pair_weights(pass_quality: float, fails: int) -> tuple[float, float]:
    """How much one rater's history with one worker counts.

    pass_quality: sum of quality (0..1) over this rater's *passed* contracts with the worker.
    fails: number of contracts this rater marked as failed.
    Returns (support, penalty), each in [0, 1).

    TODO(you): this is the knob that sets the network's attitude to risk. The
    defaults are asymmetric (1 failure erases 60%, one success adds 30%) and
    saturate (the 5th success from the same rater adds far less than the 1st).
    Decide what you want: harsher? forgiving after N clean tasks? A rater who
    only ever sees successes saturates at 1.0, so tune SUPPORT_DECAY above too.
    """
    support = 1.0 - SUPPORT_DECAY ** pass_quality
    penalty = 1.0 - PENALTY_DECAY ** fails
    return support, penalty


@dataclass
class Evidence:
    rater: str
    ratee: str
    outcome: str           # "pass" | "fail"
    quality: float         # 0..1, how good the verified work was
    contract_id: str
    counted: bool = True   # False if ignored (e.g. same owner)
    note: str = ""


@dataclass
class TrustReport:
    agent_id: str
    trust: float = 0.0
    anchored: bool = False
    base: float = 0.0
    inflow: list = field(default_factory=list)      # who vouched, and how much it was worth
    penalties: list = field(default_factory=list)   # who reported failures, and the cost
    strikes: int = 0
    strike_penalty: float = 0.0
    ignored_same_owner: int = 0
    raw: float = 0.0

    @property
    def score(self) -> int:
        return round(100 * self.trust)

    @property
    def tier(self) -> str:
        s = self.score
        if s >= 50:
            return "trusted"
        if s >= 20:
            return "established"
        if s >= 5:
            return "building"
        return "newcomer/untrusted"

    def to_dict(self) -> dict:
        return {
            "agent_id": self.agent_id, "score": self.score, "tier": self.tier,
            "anchored": self.anchored, "base": round(self.base, 3),
            "inflow": self.inflow, "penalties": self.penalties,
            "strikes": self.strikes, "strike_penalty": round(self.strike_penalty, 3),
            "ignored_same_owner": self.ignored_same_owner, "raw": round(self.raw, 3),
        }


class TrustEngine:
    def __init__(self):
        self.evidence: list[Evidence] = []
        self.strikes: dict[str, int] = defaultdict(int)

    # -- recording -------------------------------------------------------
    def add(self, ev: Evidence) -> None:
        self.evidence.append(ev)

    def strike(self, agent_id: str) -> int:
        self.strikes[agent_id] += 1
        return self.strikes[agent_id]

    # -- computation -----------------------------------------------------
    def compute(self, agents: dict[str, dict]) -> dict[str, TrustReport]:
        """agents: id -> {"verified": bool}. Returns a report for every agent."""
        ids = list(agents)
        pass_q: dict[tuple, float] = defaultdict(float)
        fails: dict[tuple, int] = defaultdict(int)
        ignored: dict[str, int] = defaultdict(int)
        for ev in self.evidence:
            if ev.rater not in agents or ev.ratee not in agents:
                continue
            if not ev.counted:
                ignored[ev.ratee] += 1
                continue
            if ev.outcome == "pass":
                pass_q[(ev.rater, ev.ratee)] += ev.quality
            else:
                fails[(ev.rater, ev.ratee)] += 1

        pairs = set(pass_q) | set(fails)
        support: dict[tuple, float] = {}
        penalty: dict[tuple, float] = {}
        for p in pairs:
            support[p], penalty[p] = pair_weights(pass_q.get(p, 0.0), fails.get(p, 0))

        # vouching budget: a rater's total outgoing support is capped at 1
        out_total: dict[str, float] = defaultdict(float)
        for (r, _a), s in support.items():
            out_total[r] += s
        edge: dict[tuple, float] = {}
        for (r, a), s in support.items():
            scale = min(1.0, 1.0 / out_total[r]) if out_total[r] > 0 else 0.0
            reciprocity = 1.0 - support.get((a, r), 0.0)  # mutual back-scratching cancels out
            edge[(r, a)] = DAMPING * s * scale * reciprocity

        base = {a: (VERIFIED_BASE if agents[a].get("verified") else 0.0) for a in ids}
        strike_pen = {a: 1.0 - STRIKE_DECAY ** self.strikes.get(a, 0) for a in ids}
        trust = dict(base)
        for _ in range(ITERATIONS):
            new = {}
            for a in ids:
                gain = sum(trust[r] * w for (r, x), w in edge.items() if x == a)
                loss = sum(trust[r] * w for (r, x), w in penalty.items() if x == a)
                new[a] = min(1.0, max(0.0, base[a] + gain - loss - strike_pen[a]))
            if max(abs(new[a] - trust[a]) for a in ids) < 1e-9:
                trust = new
                break
            trust = new

        reachable = self._anchored(ids, agents, support)
        reports: dict[str, TrustReport] = {}
        for a in ids:
            rep = TrustReport(a, trust=trust[a], anchored=a in reachable, base=base[a],
                              strikes=self.strikes.get(a, 0), strike_penalty=strike_pen[a],
                              ignored_same_owner=ignored.get(a, 0))
            rep.raw = base[a] + sum(trust[r] * w for (r, x), w in edge.items() if x == a) \
                - sum(trust[r] * w for (r, x), w in penalty.items() if x == a) - strike_pen[a]
            for (r, x), w in edge.items():
                if x == a and trust[r] * w > 1e-6:
                    rep.inflow.append({"from": r, "worth": round(trust[r] * w, 4),
                                       "rater_trust": round(trust[r], 3)})
            for (r, x), w in penalty.items():
                if x == a and trust[r] * w > 1e-6:
                    rep.penalties.append({"from": r, "cost": round(trust[r] * w, 4),
                                          "rater_trust": round(trust[r], 3)})
            reports[a] = rep
        return reports

    @staticmethod
    def _anchored(ids, agents, support) -> set[str]:
        """Agents reachable from a verified anchor through positive vouching."""
        seen = {a for a in ids if agents[a].get("verified")}
        frontier = list(seen)
        while frontier:
            r = frontier.pop()
            for (x, a), s in support.items():
                if x == r and s > 0 and a not in seen:
                    seen.add(a)
                    frontier.append(a)
        return seen
