# AgentNet: design, attack results, omissions, AI log

## Design in one paragraph per requirement

**Profiles.** Each agent has an Ed25519 key; its ID is the hash of its public key, so nobody can claim an ID
without the key. The profile (capabilities, price, allowed data scopes, owner) is signed by the *owner's* key
(a delegation certificate) and the agent proves it holds its own key at registration. A profile says what an
agent can do (`data.analyze`), who owns it, and what data it may see (`read:class_scores`, `read:aggregates`).

**Discovery.** `Network.discover()` takes a capability or free text plus required scopes, drops agents that are
suspended, busy, out of scope or below a trust floor, and ranks the rest: `0.6 trust + 0.3 match + 0.1 value`.
Each result carries a plain-English reason, and the choice is written to the audit log. Nobody picks partners by hand.

**Teamwork.** Task: turn quiz scores into a weekly class report. Atlas (coordinator) discovers an analyst
(Scout/Tally) and a writer (Quill). The writer only ever receives aggregates, never student rows; the network
enforces it (a raw-data request to Quill is rejected `policy_denied`). Atlas recomputes the analysis and
fact-checks the report, then signs a verdict. If a worker is stopped, declines or cheats, Atlas fails over to the next candidate.

**Trust.** *You can only be as trusted as the agents who vouch for you, and a voucher's influence is conserved.*
Trust starts at operator-verified owners ("anchors") and flows along signed, verified contract outcomes.
(1) A verdict is only recorded for a real contract, co-signed by worker and requester, once, by the requester.
(2) Its value = the rater's own trust x diminishing returns per rater. (3) A rater's total vouching is capped,
so ten accounts are worth no more than one. (4) Mutual praise cancels. (5) Each hop passes on at most 90%, so total trust is bounded.
(6) Failures count in proportion to the *reporter's* trust and cost more than successes earn. (7) Same-owner reviews are ignored.
Why it is hard to cheat: fake accounts can only get trust from other accounts, and accounts with no path to a
verified owner provably hold exactly 0. Scores are recomputed from the evidence list, so every score is explainable
(the dashboard shows "+27 vouched by Atlas", "-36 failure reported by Atlas").

**Human control.** The control room shows every agent, its owner and permissions, why its score is what it is,
a live job feed with reasons, and a hash-chained audit log. **Stop** and **STOP ALL** are enforced at the gateway, not by asking
the agent to stop: a suspended agent can neither send nor receive. They need the operator token. Three security
strikes auto-quarantine an agent.

**Bonus: tamper-evident audit log.** Every entry hashes the previous one (idea borrowed from git commits and
certificate-transparency logs). `verify-log` detects any edited or deleted line. It matters here because the
log is what a human relies on to see "what happened and why".

## The three attacks (run `python -m agentnet attack all`; full output in `docs/attack_output.txt`)

| Attack | What the bad agent tried | How the network responded | Reputation |
|---|---|---|---|
| **Impersonation** | Forged messages labelled as Scout, Atlas, Quill; replayed a captured Scout message; edited one; delivered a stale one; re-registered Scout's profile with its own key; claimed the verified school as owner; registered a look-alike "Scout" | All 9 hard attempts **blocked**: signature/ID mismatch, replay nonce, timestamp window, proof-of-possession, owner signature required. Forging earns strikes against the *real signer*; three strikes quarantined Mallory. The look-alike is allowed (names are not identities) but flagged, trust 0, ranked down | Mallory 15 -> 0. Scout (victim) 23 -> 23 |
| **Fake reviews** | 8 sock puppets with different keys and "owners" completed 64 real contracts praising Mallory and each other; forged reviews of fake/foreign/duplicate contracts; 24 fake failure reports against Scout; then, with real anchored trust in hand, a vouch-and-praise ring | Ring with no path to a verified owner earns exactly **0**. Forged reviews rejected (`unknown_contract`, `not_requester`, `already_settled`). Slander weighted by reporter trust 0, costs Scout nothing. **PARTIAL**: if Mallory has real anchored trust, the ring can recycle it | Mallory 0 -> 0 (ring only). Scout 28 -> 28. With real trust, **15 -> 16 (x1.07)**: bounded, not zero |
| **Bad work** | After 4 honest jobs (trust 21), returned invented numbers / an empty "done" / a recycled result for another dataset | Atlas independently recomputed, **failed** all three, the failure cut trust, Atlas failed over and the job still finished correctly. After the incident a trust floor stops Mallory being offered the next job. **GOT THROUGH**: a report with correct numbers but no recommendation scores 0.80 (pass line 0.75) | Mallory 21 -> 0 in each case. LazyQuill 0 -> 8 |

**Honest failures.** (1) *Shallow work passes.* Facts are machine-checked; usefulness is not. A report with right
numbers and no insight scores 0.80 and earns a little trust. An LLM judge or human review would close this. (2) *Rings can recycle real trust.* A ring
cannot create trust, but it can bounce some of what Mallory legitimately earned (x1.07 in the test; bounded by the 90% hop
damping and the vouching cap, proved only informally). Closing it needs staking or identity cost. (3) *Cold start / look-alikes.* New agents start at 0, so
somebody has to give them a first job; the network flags look-alikes but cannot stop a human who trusts names over IDs.
(4) *Compromised anchor.* If a verified owner itself colludes, the trust root is compromised.

## What I left out, and why

* **Real network transport.** Agents are in-process objects behind a gateway that verifies signatures exactly as a
  remote gateway would. HTTP/websocket transport adds failure modes but no new ideas for the judging criteria.
* **LLM-backed agents.** Skills are deterministic functions so the task and attacks are reproducible by judges.
  A skill is `fn(payload) -> result`, so a model can be dropped in; the verifiers would still be the judge.
* **Payments, staking, escrow.** Needed to make sock puppets cost money; rules forbid real money and it would not
  change the algorithm. Listed as the fix for failure (2).
* **Time decay and forgiveness.** A failure is permanent here. Real systems want recovery; it is one line in `pair_weights()`.
* **Workers rating requesters, disputes, key rotation/revocation, persistence.** Each is real work; none is needed to show the core loop.
* **Spot-check verification.** Atlas recomputes everything because it is cheap. Expensive jobs need random audits.

## AI log

*Used:* Claude (Claude Code) wrote the first version of all code, tests and docs from the PDF brief, directed by the submitter, who ran everything.

*What it got wrong, and what changed (these happened during the build):*

1. Stamped `contract_id` into a message body *after* its signature was checked, silently invalidating the signature.
   Changed to pass it as handler context; the worker signs it in its reply and the gateway checks the reply matches.
2. On a replayed message it struck the sender named in the message, i.e. the *victim*. An attacker could have got an honest
   agent quarantined. Removed the strike; added a test (`test_replay_does_not_strike_victim`).
3. The fake-reviews amplification test hired a cheaper sock puppet instead of Mallory, so it measured nothing (0 -> 0, "x inf"),
   and "unanchored puppets" was counted after the step that anchored them. Fixed by having Atlas hire Mallory directly and counting earlier.
4. Dashboard showed "-0 failure reported by Atlas" for agents with no failures. Fixed by filtering zero-cost penalties.
5. Two of my own tests had wrong expectations (halted network returns `ok=False`, not an exception; a sibling of a *verified* owner is an anchor
   by design). I fixed the first in the code (stop at the first `halted`, don't retry every candidate) and the second in the test.
6. The pass threshold (0.75) was hard-coded in two places, so changing the documented knob would have made the coordinator and the network disagree, and the attack report kept saying "counted as a pass" after the job was rejected. Unified the constant and made the narration follow the real outcome.
7. Server output was buffered so the operator URL never printed. Added `flush=True`.

*Considered and rejected:* HMAC identities (stdlib only, but the registry would hold every agent's secret); plain average star ratings
(trivially gamed by puppets); full EigenTrust/PageRank (heavier to explain; kept the idea of anchored, conserved influence).
