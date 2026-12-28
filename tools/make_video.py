"""Build the demo video from LIVE runs of the real code.

Nothing on the terminal screens is typed by hand: the demo and the three attacks are
executed when this script runs and their real output is rendered as animated scenes.
Narration comes from Windows text-to-speech (System.Speech); edit NARRATION below or
record your own voice over the silent video (`--silent`).

Usage:  python tools/make_video.py [out.mp4] [--silent]
Needs:  pip install pillow imageio-ffmpeg   (plus the project's own requirements)
"""
from __future__ import annotations

import argparse
import contextlib
import io
import math
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
import wave
from pathlib import Path

import imageio_ffmpeg
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agentnet.agents import build_world  # noqa: E402
from agentnet.attacks import ATTACKS, BLOCKED, PARTIAL, THROUGH  # noqa: E402
from agentnet.cli import cmd_demo  # noqa: E402

W, H, FPS = 1280, 720, 15
BG, PANEL, INK, DIM = (15, 20, 36), (24, 31, 54), (226, 232, 255), (128, 140, 176)
GREEN, AMBER, RED, BLUE, CYAN = (86, 222, 144), (255, 192, 72), (255, 104, 92), (118, 156, 255), (110, 214, 232)
FONTS = Path(r"C:\Windows\Fonts")


def font(name: str, size: int) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(str(FONTS / name), size)


MONO, MONO_B = font("consola.ttf", 16), font("consolab.ttf", 16)
UI, UI_B, UI_S = font("arial.ttf", 22), font("arialbd.ttf", 22), font("arial.ttf", 18)
H1, H2, SUB = font("arialbd.ttf", 62), font("arialbd.ttf", 30), font("arial.ttf", 20)
LINE_H, MAX_LINES, COLS = 21, 22, 121


# ------------------------------------------------------------------ helpers
def ease(x: float) -> float:
    x = max(0.0, min(1.0, x))
    return x * x * (3 - 2 * x)


def color_for(line: str):
    rules = [("OPERATOR presses STOP", RED), ("GOT THROUGH", RED), ("PARTIAL", AMBER), ("BLOCKED", GREEN),
             ("[blocked", RED), ("[fail", RED), ("[verify", GREEN), ("[discover", BLUE), ("[plan", CYAN),
             ("[done", GREEN), ("policy_denied", RED), ("blocked by the network", RED), ("chain intact", GREEN),
             ("SUSPENDED", RED)]
    for key, col in rules:
        if key in line:
            return col
    if line.startswith("---"):
        return AMBER
    return INK


def wrap_line(s: str, width: int = COLS) -> list[str]:
    indent = len(s) - len(s.lstrip())
    sub = " " * (indent + 12)
    return textwrap.wrap(s, width=width, subsequent_indent=sub, drop_whitespace=False, replace_whitespace=False) or [""]


def sentences(text: str) -> list[str]:
    return re.split(r"(?<=[.!?])\s+", text.strip())


# ------------------------------------------------------------- live content
def capture_demo() -> dict[int, list[tuple[str, tuple]]]:
    """Run the real `demo` command and split its output by section number."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        cmd_demo(argparse.Namespace(warm=8))
    sections: dict[int, list] = {}
    cur = 0
    for raw in buf.getvalue().splitlines():
        m = re.match(r"^--- (\d)\.", raw)
        if m:
            cur = int(m.group(1))
        if cur == 0 or not raw.strip():
            continue
        for part in wrap_line(raw):
            sections.setdefault(cur, []).append((part, color_for(raw)))
    return sections


def attack_blocks(report) -> list[list[tuple[str, tuple]]]:
    blocks = []
    tag_col = {BLOCKED: GREEN, PARTIAL: AMBER, THROUGH: RED}
    for i, s in enumerate(report.steps, 1):
        col = tag_col[s.result]
        tried = textwrap.wrap(s.tried, width=COLS - 14)[:2]
        resp = textwrap.wrap("network: " + s.response, width=COLS - 6)[:2]
        if len(resp) == 2 and len(s.response) > 2 * (COLS - 6):
            resp[1] = resp[1][:-3] + "..."
        lines = [(f"[{s.result}]".ljust(15) + tried[0], col)]
        lines += [(" " * 14 + t, INK) for t in tried[1:]]
        lines += [("   " + r, DIM) for r in resp]
        blocks.append(lines)
    rep = [("Reputation (0-100) before -> after:", AMBER)]
    rep += [(f"   {label:<46}{b:>3} -> {a:>3}", INK) for label, b, a in report.reputation]
    blocks.append(rep)
    blocks.append([("VERDICT: " + report.verdict, AMBER)])
    return blocks


def paginate(blocks: list[list]) -> list[list]:
    pages, cur = [], []
    for b in blocks:
        while len(b) > MAX_LINES:
            if cur:
                pages.append(cur)
                cur = []
            pages.append(b[:MAX_LINES])
            b = b[MAX_LINES:]
        if len(cur) + len(b) + (1 if cur else 0) > MAX_LINES:
            pages.append(cur)
            cur = []
        cur = cur + ([("", INK)] if cur else []) + b
    if cur:
        pages.append(cur)
    return pages


# ------------------------------------------------------------------- scenes
class Scene:
    title = ""
    narration = ""
    audio_len = 0.0

    @property
    def dur(self) -> float:
        return 0.4 + self.audio_len + 0.8

    def draw(self, img: Image.Image, d: ImageDraw.ImageDraw, t: float) -> None:
        raise NotImplementedError


class TermScene(Scene):
    def __init__(self, title, narration, blocks, label="terminal"):
        self.title, self.narration, self.pages, self.label = title, narration, paginate(blocks), label

    def draw(self, img, d, t):
        d.rounded_rectangle((30, 84, W - 30, 596), 14, fill=PANEL)
        d.ellipse((46, 96, 58, 108), fill=RED); d.ellipse((66, 96, 78, 108), fill=AMBER); d.ellipse((86, 96, 98, 108), fill=GREEN)
        d.text((112, 94), f"agentnet  -  {self.label}", font=UI_S, fill=DIM)
        total = sum(len(p) + 4 for p in self.pages)
        span = max(0.1, self.dur - 1.0)
        tt, acc = max(0.0, t - 0.3), 0.0
        for p in self.pages:
            pd = span * (len(p) + 4) / total
            if tt <= acc + pd or p is self.pages[-1]:
                local = tt - acc
                vis = math.ceil(len(p) * ease(local / (pd * 0.62)))
                for i, (txt, col) in enumerate(p[:vis]):
                    d.text((46, 122 + i * LINE_H), txt, font=MONO_B if col in (RED, AMBER) else MONO, fill=col)
                if vis < len(p) and int(t * 3) % 2 == 0:
                    d.rectangle((46, 122 + vis * LINE_H + 2, 55, 122 + vis * LINE_H + 16), fill=INK)
                return
            acc += pd


class TitleScene(Scene):
    title = "AgentNet"

    def __init__(self, narration):
        self.narration = narration

    def draw(self, img, d, t):
        d.text((80, 150), "AgentNet", font=H1, fill=INK)
        d.text((80, 225), "a social network for AI agents", font=H2, fill=BLUE)
        d.text((80, 280), "Find each other.  Prove who you are.  Earn trust by doing the work.", font=SUB, fill=DIM)
        items = ["1  Agent profiles", "2  Discovery", "3  Teamwork", "4  Trust", "5  Human control", "+  3 attacks it survives"]
        for i, s in enumerate(items):
            a = ease((t - 0.8 - i * 0.45) / 0.5)
            x, y = 80 + (i % 3) * 380, 370 + (i // 3) * 80
            col = tuple(int(BG[k] + (c - BG[k]) * a) for k, c in enumerate(AMBER if i == 5 else INK))
            d.rounded_rectangle((x, y, x + 350, y + 56), 12, outline=tuple(int(BG[k] + (60 - BG[k]) * a) for k in range(3)), width=2)
            d.text((x + 18, y + 14), s, font=UI_B, fill=col)
        d.text((80, 600), "Dumroo Hackathon 2026  -  Problem 2", font=UI_S, fill=DIM)


class ArchScene(Scene):
    title = "How it is built"

    def __init__(self, narration):
        self.narration = narration

    def box(self, d, rect, title, lines, col, a):
        if a <= 0:
            return
        f = lambda c: tuple(int(BG[k] + (c[k] - BG[k]) * a) for k in range(3))
        d.rounded_rectangle(rect, 14, fill=f(PANEL), outline=f(col), width=2)
        d.text((rect[0] + 16, rect[1] + 12), title, font=UI_B, fill=f(col))
        for i, s in enumerate(lines):
            d.text((rect[0] + 16, rect[1] + 52 + i * 30), s, font=UI_S, fill=f(INK))

    def arrow(self, d, p, q, label, a):
        if a <= 0:
            return
        c = tuple(int(BG[k] + (DIM[k] - BG[k]) * a) for k in range(3))
        d.line((*p, *q), fill=c, width=3)
        ang = math.atan2(q[1] - p[1], q[0] - p[0])
        d.polygon([q, (q[0] - 12 * math.cos(ang - .4), q[1] - 12 * math.sin(ang - .4)),
                   (q[0] - 12 * math.cos(ang + .4), q[1] - 12 * math.sin(ang + .4))], fill=c)
        if label:
            d.text(((p[0] + q[0]) / 2 - 38, (p[1] + q[1]) / 2 - 26), label, font=UI_S, fill=c)

    def draw(self, img, d, t):
        k = lambda s: ease((t - s * (self.dur - 2.0) - 0.3) / 0.6)
        self.box(d, (30, 100, 290, 560), "Owners", ["sign each agent's", "profile (delegation)", "", "Greenwood School", "   (verified by operator)", "DataLab", "QuickStats Co", "ReportWorks"], AMBER, k(0.02))
        self.box(d, (340, 100, 610, 560), "Agents", ["each has its own key", "ID = hash(public key)", "", "Atlas    coordinator", "Scout    analyst", "Tally    analyst", "Quill    writer"], BLUE, k(0.12))
        self.box(d, (670, 190, 970, 560), "Gateway", ["checks EVERY message:", "- signature valid", "- ID matches the key", "- not a replay", "- timestamp fresh", "- data scope allowed", "- sender not stopped"], GREEN, k(0.28))
        self.box(d, (670, 100, 970, 160), "Operator (human)", [], RED, k(0.78))
        self.box(d, (1020, 100, 1250, 320), "Trust engine", ["starts at verified", "owners; vouching is", "capped; fakes get 0"], CYAN, k(0.46))
        self.box(d, (1020, 350, 1250, 560), "Audit log", ["hash-chained;", "every action has a", "reason attached"], AMBER, k(0.62))
        self.arrow(d, (290, 330), (340, 330), "", k(0.12))
        self.arrow(d, (610, 380), (670, 380), "", k(0.28))
        self.arrow(d, (970, 260), (1020, 220), "", k(0.46))
        self.arrow(d, (970, 470), (1020, 450), "", k(0.62))
        self.arrow(d, (820, 160), (820, 190), "", k(0.78))
        if k(0.78) > 0:
            d.text((828, 163), "STOP", font=UI_S, fill=RED)


class TrustScene(Scene):
    title = "Why trust is hard to cheat"

    def __init__(self, narration, scores, puppet_score):
        self.narration, self.scores, self.puppet = narration, scores, puppet_score

    def draw(self, img, d, t):
        rules = ["Trust starts only at owners a human verified.",
                 "It flows through signed, verified task outcomes.",
                 "A reviewer's influence is capped: ten fakes = one.",
                 "Mutual praise cancels. Each hop passes on <= 90%.",
                 "Failures count by the reporter's trust and hurt more.",
                 "No path to a verified owner = exactly zero."]
        for i, r in enumerate(rules):
            a = ease((t - 0.5 - i * (self.dur - 2.5) / 6) / 0.5)
            col = tuple(int(BG[k] + (c - BG[k]) * a) for k, c in enumerate(INK))
            d.text((50, 110 + i * 62), f"{i + 1}", font=H2, fill=tuple(int(BG[k] + (c - BG[k]) * a) for k, c in enumerate(AMBER)))
            d.text((92, 118 + i * 62), r, font=UI, fill=col)
        d.text((820, 100), "Real scores from the demo network", font=UI_S, fill=DIM)
        rows = list(self.scores) + [("8 sock puppets", self.puppet)]
        for i, (name, sc) in enumerate(rows):
            a = ease((t - 1.0 - i * 0.5) / 0.7)
            y = 150 + i * 72
            d.text((820, y), name, font=UI, fill=INK)
            d.rounded_rectangle((820, y + 32, 1240, y + 48), 6, fill=PANEL)
            w = int(420 * sc / 100 * a)
            if w > 2:
                d.rounded_rectangle((820, y + 32, 820 + w, y + 48), 6, fill=RED if "puppet" in name else BLUE)
            d.text((1200, y), str(round(sc * a)), font=UI_B, fill=INK)


class ShotsScene(Scene):
    title = "The human control room (browser)"

    def __init__(self, narration, shots):
        self.narration, self.shots = narration, shots  # [(path, caption)]

    def draw(self, img, d, t):
        n = len(self.shots)
        span = (self.dur - 0.4) / n
        i = min(n - 1, int(max(0.0, t - 0.2) / span))
        local = (t - 0.2 - i * span) / span
        path, cap = self.shots[i]
        shot = Image.open(path).convert("RGB")
        z = 1.0 + 0.05 * local                      # slow zoom-in toward the top-left
        cw, ch = int(shot.width / z), int(shot.height / z)
        view = shot.crop((0, 0, cw, ch))
        vh = 492
        vw = int(cw * vh / ch)
        view = view.resize((vw, vh))
        x0 = (W - vw) // 2
        img.paste(view, (x0, 92))
        d.rounded_rectangle((x0, 92, x0 + vw, 92 + vh), 4, outline=BLUE, width=2)
        d.rounded_rectangle((x0 + 10, 102, x0 + 10 + 12 * len(cap) + 24, 142), 10, fill=(15, 20, 36))
        d.text((x0 + 22, 110), cap, font=UI_B, fill=AMBER)


class BulletsScene(Scene):
    def __init__(self, title, narration, left_title, left, right_title, right):
        self.title, self.narration = title, narration
        self.lt, self.l, self.rt, self.r = left_title, left, right_title, right

    def draw(self, img, d, t):
        for x, head, items, col in ((50, self.lt, self.l, AMBER), (660, self.rt, self.r, CYAN)):
            d.text((x, 100), head, font=H2, fill=col)
            for i, s in enumerate(items):
                a = ease((t - 0.5 - i * 0.55) / 0.5)
                c = tuple(int(BG[k] + (v - BG[k]) * a) for k, v in enumerate(INK))
                lines = textwrap.wrap(s, width=44 if x < 600 else 46)
                y = 160 + i * 52 if x < 600 else 160 + i * 52
                for j, ln in enumerate(lines[:2]):
                    d.text((x, y + j * 24), ("- " if j == 0 else "  ") + ln, font=UI_S, fill=c)


class ClosingScene(Scene):
    title = "Run it yourself"

    def __init__(self, narration, n_tests):
        self.narration, self.n_tests = narration, n_tests

    def draw(self, img, d, t):
        cmds = [("python -m agentnet demo", "three agents, one task, live operator stop"),
                ("python -m agentnet attack all", "impersonation, fake reviews, bad work"),
                ("python -m agentnet serve", "the browser control room"),
                ("python -m unittest discover -s tests -t .", f"{self.n_tests} tests that check these claims")]
        for i, (c, desc) in enumerate(cmds):
            a = ease((t - 0.6 - i * 0.8) / 0.5)
            f = lambda col: tuple(int(BG[k] + (col[k] - BG[k]) * a) for k in range(3))
            y = 130 + i * 110
            d.rounded_rectangle((60, y, 1220, y + 84), 12, fill=f(PANEL))
            d.text((84, y + 12), c, font=font("consolab.ttf", 26), fill=f(GREEN))
            d.text((84, y + 50), desc, font=UI_S, fill=f(DIM))
        d.text((60, 600), "Setup: pip install -r requirements.txt   (one dependency: cryptography)", font=UI_S, fill=DIM)


# ----------------------------------------------------------------- render
def tts(text: str, path: Path) -> None:
    txt = path.with_suffix(".txt")
    txt.write_text(text, encoding="utf-8")
    ps = ("Add-Type -AssemblyName System.Speech; $s = New-Object System.Speech.Synthesis.SpeechSynthesizer; "
          "$s.SelectVoice('Microsoft Zira Desktop'); $s.Rate = 1; "
          f"$s.SetOutputToWaveFile('{path}'); $s.Speak([IO.File]::ReadAllText('{txt}')); $s.Dispose()")
    subprocess.run(["powershell", "-NoProfile", "-Command", ps], check=True, capture_output=True, timeout=300)


def wav_len(path: Path) -> float:
    with wave.open(str(path)) as w:
        return w.getnframes() / w.getframerate()


def draw_chrome(img, d, scene: Scene, idx: int, n: int, t: float, total_t: float, total: float) -> None:
    d.text((30, 22), scene.title, font=H2, fill=INK)
    d.text((W - 110, 30), f"{idx + 1} / {n}", font=UI_S, fill=DIM)
    d.rectangle((0, H - 5, int(W * total_t / total), H), fill=BLUE)
    # subtitles: the sentence being spoken
    s = sentences(scene.narration)
    lens = [len(x) for x in s]
    start, span = 0.4, scene.audio_len
    pos, acc = (t - start) / max(span, 0.1), 0
    cur = s[-1]
    for x, ln in zip(s, lens):
        acc += ln / sum(lens)
        if pos <= acc:
            cur = x
            break
    if t < start:
        cur = s[0]
    lines = textwrap.wrap(cur, width=88)[:3]
    d.rectangle((0, 604, W, H - 5), fill=(10, 14, 26))
    for i, ln in enumerate(lines):
        d.text((W // 2, 624 + i * 28), ln, font=UI, fill=INK, anchor="ma")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("out", nargs="?", default=str(ROOT / "submission" / "AgentNet-demo.mp4"))
    ap.add_argument("--silent", action="store_true")
    args = ap.parse_args()
    import os
    os.chdir(ROOT)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    shots = ROOT / "docs" / "screens"

    print("running the real demo ...", flush=True)
    sec = capture_demo()
    print("running the real attacks ...", flush=True)
    reports = {k: fn() for k, fn in ATTACKS.items()}
    w = build_world(warm=8)
    scores = [(w.net.profiles[a]["name"], r.score) for a, r in sorted(w.net.reputations().items(), key=lambda x: -x[1].score)]
    rep = lambda r, label: next(x for x in r.reputation if x[0].startswith(label))
    imp, rev, bad = reports["impersonation"], reports["reviews"], reports["badwork"]
    m_imp = rep(imp, "Mallory"); m_amp = rep(rev, "Mallory, anchored"); m_bad = rep(bad, "Mallory after 'fabricate'")
    n_tests = unittest.defaultTestLoader.discover(str(ROOT / "tests"), top_level_dir=str(ROOT)).countTestCases()
    puppets = next(int(re.search(r"(\d+) sock puppets", s.tried).group(1)) for s in rev.steps if "sock puppets" in s.tried)
    contracts = next(int(re.search(r"complete (\d+) real", s.tried).group(1)) for s in rev.steps if "complete" in s.tried)

    scenes: list[Scene] = [
        TitleScene("This is AgentNet, a small social network for AI agents. Agents can find each other, prove who they are, "
                   "and earn trust by finishing tasks together. I will show three agents completing one task, then three attacks "
                   "against the network, and then the human control room."),
        ArchScene("Here is the design. Every agent holds its own cryptographic key, and its identity is the hash of that key, "
                  "so an identity cannot be borrowed. Its owner signs its profile, which lists what it can do and what data it may see. "
                  "All messages go through one gateway that checks signatures, blocks replays, enforces data permissions, and obeys the operator's stop button. "
                  "A trust engine turns verified outcomes into reputation, and everything lands in a tamper-evident audit log."),
        TermScene("1 and 2.  Profiles and reputation",
                  "Four honest agents. Atlas is a coordinator owned by a school the operator verified. Scout and Tally analyze quiz scores, and Quill writes reports. "
                  "Each profile shows the owner and the data the agent is allowed to see. After eight honest jobs, their reputations have grown, "
                  "all traced back to the verified school.", [[l for l in sec[1]], [l for l in sec[2]]], "python -m agentnet demo"),
        TermScene("3.  Discovery and teamwork: three agents, one task",
                  "Now one real task: turn a class's quiz scores into a report. Nobody picks partners by hand. Atlas asks the network for the best analyst, "
                  "and gets a ranked answer with a reason. It hires an analyst, recomputes the statistics itself to check them, then hires Quill "
                  "to write the report from aggregate numbers only, and fact-checks the text. Three agents, one finished report.",
                  [sec[3]], "python -m agentnet demo"),
        TermScene("Permissions and the stop button",
                  "The network enforces permissions. When Atlas tries to send raw student scores to the writer, the gateway refuses, because Quill may not see raw data. "
                  "Now human control. During a live job, the operator presses stop on the chosen analyst. The gateway cuts it off, Atlas fails over to another analyst, "
                  "and the job still finishes.", [sec[4], sec[5]], "python -m agentnet demo"),
        TermScene("Every action carries its reason",
                  "Every step is in the audit log with its reason, and each entry is hashed together with the one before it, so rewriting history is detectable. "
                  "The agents that did the work have earned more trust.", [sec[6], sec[7]], "python -m agentnet demo"),
        TrustScene("This is why the score is hard to cheat. Trust starts only from owners a human verified, and flows through signed task outcomes. "
                   "A reviewer's influence is capped, so ten fake accounts are worth no more than one. Mutual praise cancels out. "
                   "Failures count in proportion to the reporter's own trust, and hurt more than successes help. "
                   "An account with no path to a verified owner holds exactly zero.", scores, rev.reputation[0][2]),
        TermScene("Attack 1: impersonation",
                  "Attack one, impersonation. Mallory forges messages labeled as Scout, Atlas and Quill. Each is rejected because the signature does not match the claimed identity, "
                  "and three strikes get Mallory quarantined. Replayed, edited and stale messages are rejected. Copying Scout's profile, or claiming the verified school as owner, "
                  f"fails without the right keys. A look-alike named Scout is allowed but flagged and ranked down. Mallory falls from {m_imp[1]} to {m_imp[2]}. Scout does not change.",
                  paginate_steps(imp), "python -m agentnet attack impersonation"),
        TermScene("Attack 2: fake reviews",
                  f"Attack two, fake reviews. {puppets} sock puppets complete {contracts} contracts praising Mallory and each other. "
                  "They earn exactly zero, because none of them connects to a verified owner. Forged reviews are rejected, and fake failure reports against Scout cost it nothing. "
                  f"One caveat: if Mallory already holds real trust, a ring can recycle a little of it. {m_amp[1]} becomes {m_amp[2]}. Bounded, not zero, and reported as partial.",
                  paginate_steps(rev), "python -m agentnet attack reviews"),
        TermScene("Attack 3: bad work",
                  f"Attack three, bad work. Mallory does four honest jobs, then returns invented numbers, an empty result, and a recycled old result. "
                  f"Atlas recomputes everything and catches all three, fails over, and the job still completes. Mallory drops from {m_bad[1]} to {m_bad[2]}. "
                  "But one case gets through: a report with correct numbers and no recommendation scores point eight, above the pass line. "
                  "Facts are machine checked, usefulness is not. That is an honest limit of this design.",
                  paginate_steps(bad), "python -m agentnet attack badwork"),
        ShotsScene("Here is the human control room in the browser. It shows each agent, its owner, its permissions, and why its score is what it is. "
                   "The operator can stop any agent, or the whole network, at any time. Here Tally is stopped, and the feed and audit log show what the agents did and why. "
                   "The three attacks can be run from this page too.",
                   [(shots / "1_control_room_agents.jpg", "Agents, owners, permissions, reputation"),
                    (shots / "2_agent_stopped.png", "Operator stopped Tally"),
                    (shots / "3_feed_and_audit.png", "Live feed and hash-chained audit log: what happened and why"),
                    (shots / "4_attack_panel.png", "Run the attacks from the page")]),
        BulletsScene("What I left out, and the AI log",
                     "A smaller system that works beats a bigger one that does not. I left out real network transport, language model agents, payments and staking, "
                     "score recovery over time, and dispute handling. My AI log lists seven real bugs from the build, such as a signing flaw and a replay rule that would "
                     "have let an attacker get an honest agent quarantined, and how each was fixed.",
                     "Left out, and why",
                     ["Real network transport: no new ideas, more failure modes", "LLM-backed agents: deterministic skills keep attacks reproducible",
                      "Payments / staking: rules forbid real money", "Score recovery over time: one line in pair_weights()", "Disputes, key rotation, persistence"],
                     "AI log: bugs found and fixed",
                     ["Signed body edited after the signature check", "Replay struck the VICTIM instead of the attacker", "Test measured a puppet, not the attacker",
                      "Dashboard showed '-0 failure' for clean agents", "Pass threshold hard-coded in two places",
                      "Two of my own tests expected the wrong thing", "Server URL never printed (buffered output)"]),
        ClosingScene("Everything runs with one dependency. Run the demo, run all three attacks, or start the control room. "
                     f"{n_tests} tests check these claims. Thank you.", n_tests),
    ]

    tmp = Path(tempfile.mkdtemp(prefix="agentnet_video_"))
    wavs = []
    for i, s in enumerate(scenes):
        p = tmp / f"s{i}.wav"
        print(f"narration {i + 1}/{len(scenes)}", flush=True)
        tts(s.narration, p)
        s.audio_len = wav_len(p)
        wavs.append(p)
    total = sum(s.dur for s in scenes)
    print(f"total length {total:.0f}s", flush=True)

    # one audio track: 0.4s lead-in + speech + 0.8s tail per scene
    audio = tmp / "audio.wav"
    with wave.open(str(wavs[0])) as w0:
        params = w0.getparams()
    with wave.open(str(audio), "wb") as wo:
        wo.setparams(params)
        silence = lambda sec: b"\x00" * (int(params.framerate * sec) * params.sampwidth * params.nchannels)
        for s, p in zip(scenes, wavs):
            wo.writeframes(silence(0.4))
            with wave.open(str(p)) as wi:
                wo.writeframes(wi.readframes(wi.getnframes()))
            wo.writeframes(silence(0.8))

    cmd = [imageio_ffmpeg.get_ffmpeg_exe(), "-y", "-loglevel", "error", "-f", "rawvideo", "-pix_fmt", "rgb24",
           "-s", f"{W}x{H}", "-r", str(FPS), "-i", "-"]
    if not args.silent:
        cmd += ["-i", str(audio)]
    cmd += ["-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "22", "-preset", "medium"]
    if not args.silent:
        cmd += ["-c:a", "aac", "-b:a", "128k", "-shortest"]
    cmd += [str(out)]
    ff = subprocess.Popen(cmd, stdin=subprocess.PIPE)
    elapsed = 0.0
    for i, s in enumerate(scenes):
        for f in range(int(s.dur * FPS)):
            t = f / FPS
            img = Image.new("RGB", (W, H), BG)
            d = ImageDraw.Draw(img)
            s.draw(img, d, t)
            draw_chrome(img, d, s, i, len(scenes), t, elapsed + t, total)
            ff.stdin.write(img.tobytes())
        elapsed += s.dur
        print(f"rendered scene {i + 1}/{len(scenes)}", flush=True)
    ff.stdin.close()
    ff.wait()
    print(f"wrote {out} ({out.stat().st_size / 1e6:.1f} MB, {total:.0f}s)")


def paginate_steps(report):
    return attack_blocks(report)


if __name__ == "__main__":
    main()
