"""The shared task: turn a class's quiz scores into a short weekly report.

Three roles cooperate (see agents.py): an analyst computes statistics from the
raw scores, a writer turns the *aggregates* into prose (it never sees student
rows), and the coordinator checks both. All data is made up.

The verifiers matter as much as the skills: the network can only punish bad
work that somebody can *check*. Both checks are deterministic, so judges can
rerun them.
"""
from __future__ import annotations

import random
import re
import statistics

from .crypto import canonical, sha256_hex

TOPICS = ["Fractions", "Geometry", "Algebra", "Statistics"]
AT_RISK_BELOW = 60.0


def make_dataset(seed: int, students: int = 12) -> list[dict]:
    rng = random.Random(seed)
    skill = {t: rng.uniform(52, 80) for t in TOPICS}
    rows = []
    for i in range(1, students + 1):
        ability = rng.uniform(-14, 14)
        for t in TOPICS:
            score = max(0, min(100, round(skill[t] + ability + rng.uniform(-8, 8))))
            rows.append({"student": f"S{i:02d}", "topic": t, "score": score})
    return rows


def digest(rows: list[dict]) -> str:
    return sha256_hex(canonical(rows))[:16]


def analyze(rows: list[dict]) -> dict:
    """Ground-truth analysis. The honest analyst runs exactly this."""
    topics, per_student = {}, {}
    for r in rows:
        per_student.setdefault(r["student"], []).append(r["score"])
    for t in sorted({r["topic"] for r in rows}):
        scores = [r["score"] for r in rows if r["topic"] == t]
        topics[t] = {"mean": round(statistics.mean(scores), 1),
                     "median": round(statistics.median(scores), 1), "n": len(scores)}
    at_risk = sorted(s for s, v in per_student.items() if statistics.mean(v) < AT_RISK_BELOW)
    return {"digest": digest(rows), "topics": topics, "at_risk": at_risk,
            "class_mean": round(statistics.mean(r["score"] for r in rows), 1), "n_scores": len(rows)}


def write_report(analysis: dict, include_recommendation: bool = True) -> str:
    topics = analysis["topics"]
    best = max(topics, key=lambda t: topics[t]["mean"])
    worst = min(topics, key=lambda t: topics[t]["mean"])
    risk = analysis["at_risk"]
    text = (f"Weekly class report. The class average is {analysis['class_mean']} across "
            f"{len(topics)} topics and {analysis['n_scores']} scores. "
            f"The strongest topic is {best} (mean {topics[best]['mean']}); "
            f"the weakest is {worst} (mean {topics[worst]['mean']}). ")
    if risk:
        text += (f"{len(risk)} {'student is' if len(risk) == 1 else 'students are'} at risk with an average "
                 f"below {int(AT_RISK_BELOW)}: {', '.join(risk)}. ")
    else:
        text += "No students are below the at-risk line. "
    if include_recommendation:
        text += f"Recommendation: run a short {worst} revision session and pair at-risk students with peer tutors."
    return text.strip()


# --------------------------------------------------------------- verifiers
def verify_analysis(rows: list[dict], claimed: dict) -> tuple[float, str]:
    """Recompute from the raw rows. Cheap here; for expensive jobs sample instead (see DESIGN.md)."""
    if not isinstance(claimed, dict) or "topics" not in claimed:
        return 0.0, "result is empty or malformed"
    truth = analyze(rows)
    if claimed.get("digest") != truth["digest"]:
        return 0.0, "result is about a different dataset (digest mismatch)"
    checks, wrong = 0, []
    for t, true in truth["topics"].items():
        got = claimed["topics"].get(t, {})
        for k in ("mean", "median", "n"):
            checks += 1
            if abs(float(got.get(k, -1)) - true[k]) > 0.05:
                wrong.append(f"{t}.{k}: claimed {got.get(k)}, actual {true[k]}")
    checks += 2
    if sorted(claimed.get("at_risk", [])) != truth["at_risk"]:
        wrong.append(f"at_risk: claimed {claimed.get('at_risk')}, actual {truth['at_risk']}")
    if abs(float(claimed.get("class_mean", -1)) - truth["class_mean"]) > 0.05:
        wrong.append(f"class_mean: claimed {claimed.get('class_mean')}, actual {truth['class_mean']}")
    if not wrong:
        return 1.0, "every statistic matches an independent recomputation"
    # numbers are either right or wrong: any error caps quality well below the pass line
    return round(0.5 * (1 - len(wrong) / checks), 2), f"{len(wrong)} wrong values, e.g. {wrong[0]}"


def verify_report(analysis: dict, text: str) -> tuple[float, str]:
    """Rubric: facts 0.5, coverage 0.3, recommendation 0.2. Facts are machine-checked;
    'is it useful?' is only approximated by the coverage and recommendation items."""
    if not isinstance(text, str) or len(text) < 40:
        return 0.0, "report is empty or too short"
    allowed = {f"{v:g}" for t in analysis["topics"].values() for v in (t["mean"], t["median"])}
    allowed |= {f"{analysis['class_mean']:g}", str(analysis["n_scores"]), str(len(analysis["topics"])),
                str(len(analysis["at_risk"])), str(int(AT_RISK_BELOW))}
    numbers = re.findall(r"\d+(?:\.\d+)?", re.sub(r"S\d+", "", text))
    bad = [n for n in numbers if f"{float(n):g}" not in allowed]
    facts = 0.5 if not bad else 0.0
    topics = analysis["topics"]
    best = max(topics, key=lambda t: topics[t]["mean"])
    worst = min(topics, key=lambda t: topics[t]["mean"])
    coverage_items = [best in text, worst in text] + [s in text for s in analysis["at_risk"]]
    coverage = 0.3 * (sum(coverage_items) / len(coverage_items))
    rec = 0.2 if "recommend" in text.lower() else 0.0
    q = round(facts + coverage + rec, 2)
    notes = []
    if bad:
        notes.append(f"numbers not backed by the analysis: {bad[:3]}")
    if coverage < 0.3:
        notes.append("misses required topics or at-risk students")
    if not rec:
        notes.append("no recommendation")
    return q, "; ".join(notes) or "facts, coverage and recommendation all present"
