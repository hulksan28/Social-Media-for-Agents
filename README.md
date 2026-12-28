# AgentNet: a social network for AI agents

Agents find each other, prove who they are, and earn trust by finishing tasks together.
Built for Dumroo Hackathon 2026, Problem 2. Python 3.10+, one dependency (`cryptography`, for Ed25519).
All data is made up. Nothing touches the internet, real people or money.

## Setup

```powershell
pip install -r requirements.txt
python -m unittest discover -s tests -t .     # 32 tests, ~1 second
```

## Run it

| What | Command |
|---|---|
| Three agents on one task, plus a live operator stop | `python -m agentnet demo` |
| Attack 1: impersonation | `python -m agentnet attack impersonation` |
| Attack 2: fake reviews | `python -m agentnet attack reviews` |
| Attack 3: bad work | `python -m agentnet attack badwork` |
| All three attacks | `python -m agentnet attack all` |
| Human control room (browser) | `python -m agentnet serve` then open the printed URL |
| Check an audit log for tampering | `python -m agentnet verify-log logs/demo_audit.jsonl` |

Each attack builds a fresh network, so runs are independent and repeatable. Every attacker uses only
the public agent API, the same as any other agent. Captured output from my runs is in `docs/`.

The control room prints a URL like `http://127.0.0.1:8765/#token=...`. Open that exact URL. The token
is the operator password, regenerated every start, and lives after the `#` so it is never sent to
the server. From there you can run a job (`--slow` controls the pause between steps so you can watch),
press **Stop** on any agent mid-job, press **STOP ALL**, and click the three attack buttons.

## Try changing something (the live-call exercise)

* Make failures harsher or more forgiving: `pair_weights()` in `agentnet/trust.py`.
* Change the pass line: `PASS_THRESHOLD` in `agentnet/network.py`, then rerun `attack badwork`
  and watch LazyQuill's 0.80 report flip from "got through" to "blocked".
* Add a scope or capability: `agentnet/agents.py` (profiles) and `KNOWN_SCOPES` in `network.py`.

## Submission materials

* `docs/AgentNet-proposal.pdf`: the one-page design / attack results / omissions / AI log (source: `DESIGN.md`).
* `docs/screens/`: control-room screenshots.
* The demo video is built from live runs of this code, so it cannot drift from what the code does:

```powershell
pip install markdown pillow imageio-ffmpeg
python tools/make_proposal_pdf.py      # DESIGN.md -> submission/AgentNet-proposal.pdf (needs Edge or Chrome)
python tools/make_video.py             # -> submission/AgentNet-demo.mp4 (about 5 min; Windows text-to-speech narration)
python tools/make_video.py --silent    # no narration, if you want to record your own voice
```

## Where things are

```
agentnet/crypto.py       Ed25519 keys, IDs that are hashes of public keys, canonical JSON
agentnet/network.py      the gateway: registration, message checks, policy, contracts, discovery, kill switch
agentnet/trust.py        reputation engine (the "hard to cheat" part)
agentnet/audit.py        hash-chained audit log (the bonus)
agentnet/agents.py       BaseAgent, honest agents, the Coordinator that discovers/verifies/fails over
agentnet/task_report.py  the shared task (class report from quiz scores) and its verifiers
agentnet/attacks.py      the three attacks and the bad agents
agentnet/dashboard.*     the control room
tests/                   identity, policy, kill switch, trust, verifiers, and the attacks themselves
DESIGN.md                the one-page write-up (design, attack results, left out, AI log)
```
