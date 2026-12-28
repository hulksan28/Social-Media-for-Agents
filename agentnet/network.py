"""The network gateway: registry, message verification, policy, contracts,
discovery, reputation bookkeeping and the human kill switch.

Every message between agents passes through `Network.deliver`. An agent that
is suspended, forged, replayed or out of scope never reaches its target, so
"stop at any time" does not depend on the agent being cooperative.
"""
from __future__ import annotations

import copy
import hmac
import re
import secrets
import threading
import time
from dataclasses import dataclass

from .audit import AuditLog
from .crypto import canonical, id_from_pubkey, sha256_hex, verify
from .trust import Evidence, TrustEngine, TrustReport

KNOWN_SCOPES = {"read:class_scores", "read:aggregates", "write:report"}
DATA_CLASS_SCOPE = {"raw": "read:class_scores", "aggregates": "read:aggregates"}
CLOCK_SKEW = 60.0          # seconds an envelope stays valid
QUARANTINE_STRIKES = 3
PASS_THRESHOLD = 0.75      # verdict quality needed to count as a pass


class Rejected(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code, self.message = code, message


def envelope_bytes(env: dict) -> bytes:
    return canonical({k: v for k, v in env.items() if k != "sig"})


@dataclass
class Contract:
    id: str
    requester: str
    worker: str
    capability: str
    request_hash: str
    status: str = "open"            # open -> delivered -> settled | failed
    result_hash: str = ""
    verdict: dict | None = None

    def to_dict(self) -> dict:
        return dict(self.__dict__)


class Network:
    def __init__(self, audit_path=None, clock=None, operator_token: str | None = None):
        self.clock = clock or time.time
        self.audit = AuditLog(audit_path, clock=self.clock)
        self.trust = TrustEngine()
        self.operator_token = operator_token or secrets.token_hex(8)
        self.lock = threading.RLock()
        self.profiles: dict[str, dict] = {}
        self.handlers: dict[str, object] = {}
        self.owners_verified: set[str] = set()
        self.suspended: dict[str, str] = {}     # agent_id -> reason
        self.available: dict[str, bool] = {}
        self.lookalike_of: dict[str, str] = {}
        self.halted = False
        self.contracts: dict[str, Contract] = {}
        self._nonces: dict[tuple, float] = {}

    # ------------------------------------------------------------- operator
    def _check_operator(self, token: str) -> None:
        if not hmac.compare_digest(str(token), self.operator_token):
            self.audit.append("network", "operator.denied", {}, "wrong operator token")
            raise Rejected("operator_denied", "wrong operator token")

    def verify_owner(self, owner_id: str, token: str, why: str = "") -> None:
        """Operator vouches that a human/organisation is who it says it is."""
        self._check_operator(token)
        with self.lock:
            self.owners_verified.add(owner_id)
            self.audit.append("operator", "owner.verified", {"owner": owner_id},
                              why or "operator verified this owner out of band; its agents become trust anchors")

    def suspend(self, agent_id: str, token: str, reason: str = "operator stop") -> None:
        self._check_operator(token)
        with self.lock:
            if agent_id not in self.profiles:
                raise Rejected("unknown_agent", agent_id)
            self.suspended[agent_id] = reason
            self.audit.append("operator", "agent.suspended", {"agent": agent_id}, reason)

    def resume(self, agent_id: str, token: str) -> None:
        self._check_operator(token)
        with self.lock:
            self.suspended.pop(agent_id, None)
            self.audit.append("operator", "agent.resumed", {"agent": agent_id}, "operator resumed agent")

    def halt_all(self, token: str, reason: str = "operator emergency stop") -> None:
        self._check_operator(token)
        with self.lock:
            self.halted = True
            self.audit.append("operator", "network.halted", {}, reason)

    def resume_all(self, token: str) -> None:
        self._check_operator(token)
        with self.lock:
            self.halted = False
            self.audit.append("operator", "network.resumed", {}, "operator lifted the emergency stop")

    # --------------------------------------------------------- registration
    def register(self, package: dict, handler=None) -> str:
        """package = {profile, owner_sig, pop}. See agents.BaseAgent.registration()."""
        with self.lock:
            p = package.get("profile") or {}
            try:
                self._validate_registration(package, p)
            except Rejected as e:
                self.audit.append("network", "register.rejected", {"claimed_id": p.get("agent_id"),
                                  "name": p.get("name"), "code": e.code}, e.message)
                raise
            aid = p["agent_id"]
            norm = re.sub(r"\W+", "", p["name"].lower())
            for other_id, other in self.profiles.items():
                if re.sub(r"\W+", "", other["name"].lower()) == norm:
                    self.lookalike_of[aid] = other_id
                    break
            self.profiles[aid] = p
            self.handlers[aid] = handler
            self.available[aid] = True
            self.audit.append(aid, "agent.registered",
                              {"name": p["name"], "owner": p["owner_name"], "capabilities":
                               [c["name"] for c in p["capabilities"]], "scopes": p["scopes"],
                               "lookalike_of": self.lookalike_of.get(aid)},
                              "owner delegation and proof-of-possession verified")
            return aid

    def _validate_registration(self, package: dict, p: dict) -> None:
        need = {"agent_id", "pubkey", "name", "owner_id", "owner_pubkey", "owner_name",
                "capabilities", "scopes", "description", "price"}
        if not need <= set(p):
            raise Rejected("bad_profile", f"missing fields {sorted(need - set(p))}")
        if id_from_pubkey(p["pubkey"], "ag") != p["agent_id"]:
            raise Rejected("identity_mismatch", "agent_id is not the hash of the public key")
        if id_from_pubkey(p["owner_pubkey"], "ow") != p["owner_id"]:
            raise Rejected("identity_mismatch", "owner_id is not the hash of the owner key")
        if not verify(p["owner_pubkey"], canonical(p), package.get("owner_sig", "")):
            raise Rejected("bad_delegation", "owner did not sign this profile; "
                           "cannot claim an owner without its key")
        if not verify(p["pubkey"], canonical({"register": p}), package.get("pop", "")):
            raise Rejected("no_proof_of_possession", "registrant does not hold the agent's private key")
        if p["agent_id"] in self.profiles:
            raise Rejected("duplicate", "agent already registered")
        unknown = set(p["scopes"]) - KNOWN_SCOPES
        if unknown:
            raise Rejected("bad_scope", f"unknown scopes {sorted(unknown)}")

    # --------------------------------------------------------- verification
    def _strike(self, agent_id: str, code: str, why: str) -> None:
        n = self.trust.strike(agent_id)
        self.audit.append("network", "agent.strike", {"agent": agent_id, "code": code, "strikes": n}, why)
        if n >= QUARANTINE_STRIKES and agent_id not in self.suspended:
            self.suspended[agent_id] = "auto-quarantine after repeated security strikes"
            self.audit.append("network", "agent.quarantined", {"agent": agent_id},
                              f"{n} strikes; suspended until an operator reviews")

    def _reject(self, env: dict, code: str, msg: str, strike_signer: str | None = None) -> Rejected:
        env = env if isinstance(env, dict) else {}
        self.audit.append("network", "message.rejected",
                          {"claimed_from": env.get("from"), "to": env.get("to"), "type": env.get("type"),
                           "code": code}, msg)
        if strike_signer and strike_signer in self.profiles:
            self._strike(strike_signer, code, msg)
        return Rejected(code, msg)

    def _check_envelope(self, env: dict) -> dict:
        """Authenticate a message. Returns the sender's profile or raises Rejected."""
        if self.halted:
            raise self._reject(env, "halted", "operator emergency stop is active")
        need = {"v", "from", "pubkey", "to", "type", "body", "nonce", "ts", "sig"}
        if not isinstance(env, dict) or not need <= set(env):
            raise self._reject(env if isinstance(env, dict) else {}, "malformed", "missing envelope fields")
        if not verify(env["pubkey"], envelope_bytes(env), env["sig"]):
            raise self._reject(env, "bad_signature", "signature does not match the message and key")
        signer = id_from_pubkey(env["pubkey"], "ag")
        if signer != env["from"]:
            raise self._reject(env, "identity_mismatch",
                               f"message claims to be {env['from']} but is signed by key {signer}: "
                               "impersonation attempt", strike_signer=signer)
        prof = self.profiles.get(env["from"])
        if not prof or prof["pubkey"] != env["pubkey"]:
            raise self._reject(env, "unknown_sender", "sender is not registered")
        if env["from"] in self.suspended:
            raise self._reject(env, "suspended", f"sender suspended: {self.suspended[env['from']]}")
        now = self.clock()
        if abs(now - env["ts"]) > CLOCK_SKEW:
            raise self._reject(env, "stale", "timestamp outside the allowed window (possible replay)")
        key = (env["from"], env["nonce"])
        if key in self._nonces:
            # no strike: a replay is sent by someone who does NOT hold the key; striking the
            # named sender would let an attacker get an honest agent quarantined.
            raise self._reject(env, "replay", "this message was already delivered once")
        self._nonces[key] = now
        for k in [k for k, t in self._nonces.items() if now - t > 2 * CLOCK_SKEW]:
            del self._nonces[k]
        return prof

    # ------------------------------------------------------------- delivery
    def deliver(self, env: dict) -> dict | None:
        """Authenticate, apply policy, route, and authenticate the reply."""
        with self.lock:
            sender = self._check_envelope(env)
            if env["to"] == "net":
                return self._handle_network_message(env, sender)
            target = self.profiles.get(env["to"])
            if not target:
                raise self._reject(env, "unknown_recipient", "recipient is not registered")
            if env["to"] in self.suspended:
                raise self._reject(env, "suspended", f"recipient suspended: {self.suspended[env['to']]}")
            if env["type"] == "task.request":
                contract = self._open_contract(env, sender, target)
            else:
                contract = None
            handler = self.handlers.get(env["to"])
        ctx = {"contract_id": contract.id if contract else None}
        reply = copy.deepcopy(handler.handle(copy.deepcopy(env), ctx)) if handler else None
        with self.lock:
            if reply is None:
                return None
            self._check_envelope(reply)
            if reply["to"] != env["from"] or reply["from"] != env["to"]:
                raise self._reject(reply, "bad_reply", "reply is not from the recipient to the sender")
            if contract and reply["body"].get("contract_id") != contract.id:
                raise self._reject(reply, "bad_reply", "reply does not reference the contract it answers")
            if contract and reply["type"] == "task.result":
                contract.status = "delivered"
                contract.result_hash = sha256_hex(canonical(reply["body"]))
                self.audit.append(reply["from"], "task.delivered", {"contract": contract.id},
                                  "worker returned a signed result; awaiting requester's verdict")
            elif contract and reply["type"] == "task.decline":
                contract.status = "failed"
                self.audit.append(reply["from"], "task.declined", {"contract": contract.id},
                                  reply["body"].get("reason", "worker declined"))
            return reply

    def _open_contract(self, env: dict, sender: dict, target: dict) -> Contract:
        body = env["body"]
        cap = body.get("capability")
        if cap not in {c["name"] for c in target["capabilities"]}:
            raise self._reject(env, "capability_not_offered", f"{target['name']} does not offer {cap}")
        need = DATA_CLASS_SCOPE.get(body.get("data_class", ""))
        if body.get("data_class") and need is None:
            raise self._reject(env, "bad_data_class", f"unknown data class {body.get('data_class')}")
        if need and need not in target["scopes"]:
            raise self._reject(
                env, "policy_denied",
                f"{target['name']} is not allowed to receive {body['data_class']} data (needs scope {need})")
        cid = "c_" + sha256_hex(envelope_bytes(env) + env["sig"].encode())[:12]
        contract = Contract(cid, env["from"], env["to"], cap, sha256_hex(canonical(env)))
        self.contracts[cid] = contract
        self.audit.append(env["from"], "task.requested",
                          {"contract": cid, "worker": env["to"], "capability": cap},
                          body.get("why", "requester selected this worker"))
        return contract

    def _handle_network_message(self, env: dict, sender: dict) -> dict | None:
        t, body = env["type"], env["body"]
        if t == "presence":
            self.available[env["from"]] = bool(body.get("available"))
            self.audit.append(env["from"], "agent.presence", {"available": self.available[env["from"]]},
                              "agent reported its own availability")
            return None
        if t == "task.verdict":
            self._settle(env, body)
            return None
        raise self._reject(env, "unknown_type", f"network does not handle {t}")

    def _settle(self, env: dict, body: dict) -> None:
        c = self.contracts.get(body.get("contract_id"))
        if c is None:
            raise self._reject(env, "unknown_contract", "no such contract; a review needs a real task", strike_signer=env["from"])
        if env["from"] != c.requester:
            raise self._reject(env, "not_requester", "only the requester of a contract can review it",
                               strike_signer=env["from"])
        if c.status == "settled":
            raise self._reject(env, "already_settled", "this contract already has a review")
        if c.status != "delivered":
            raise self._reject(env, "not_delivered", f"worker never delivered (status {c.status}); nothing to review",
                               strike_signer=env["from"])
        if body.get("result_hash") != c.result_hash:
            raise self._reject(env, "result_mismatch", "verdict does not match the result the worker signed")
        quality = max(0.0, min(1.0, float(body.get("quality", 0.0))))
        outcome = "pass" if body.get("outcome") == "pass" and quality >= PASS_THRESHOLD else "fail"
        same_owner = self.profiles[c.requester]["owner_id"] == self.profiles[c.worker]["owner_id"]
        c.status, c.verdict = "settled", {"outcome": outcome, "quality": quality, "reason": body.get("reason", "")}
        self.trust.add(Evidence(c.requester, c.worker, outcome, quality, c.id, counted=not same_owner,
                                note=body.get("reason", "")))
        self.audit.append(c.requester, "task.settled",
                          {"contract": c.id, "worker": c.worker, "outcome": outcome, "quality": round(quality, 2),
                           "counted": not same_owner},
                          body.get("reason", "") + (" [same owner: evidence ignored]" if same_owner else ""))

    # ----------------------------------------------------------- reputation
    def reputations(self) -> dict[str, TrustReport]:
        with self.lock:
            meta = {a: {"verified": p["owner_id"] in self.owners_verified} for a, p in self.profiles.items()}
            return self.trust.compute(meta)

    def reputation(self, agent_id: str) -> TrustReport:
        return self.reputations()[agent_id]

    # ------------------------------------------------------------ discovery
    def discover(self, requester_id: str, capability: str | None = None, query: str | None = None,
                 required_scopes=(), exclude=(), top_k: int = 5, min_trust: float = 0.0) -> list[dict]:
        """Rank partners for a task. Returns candidates with an explanation each."""
        if not capability and not query:
            raise ValueError("give a capability or a free-text query")
        reps = self.reputations()
        qtokens = set(re.findall(r"[a-z0-9]+", (query or "").lower()))
        out = []
        with self.lock:
            for aid, p in self.profiles.items():
                if aid == requester_id or aid in exclude:
                    continue
                skip = self._ineligible(aid, p, capability, required_scopes, reps, min_trust)
                if skip:
                    continue
                match = self._match(p, capability, qtokens)
                if match <= 0:
                    continue
                rep = reps[aid]
                value = 1.0 / (1.0 + p["price"])
                rank = 0.6 * rep.trust + 0.3 * match + 0.1 * value
                flag = self.lookalike_of.get(aid)
                if flag:
                    rank *= 0.5
                why = (f"capability match {match:.2f}; trust {rep.score} ({rep.tier}"
                       f"{', anchored' if rep.anchored else ', not anchored to a verified owner'}); "
                       f"price {p['price']}; owner {p['owner_name']}"
                       f"{' [verified]' if p['owner_id'] in self.owners_verified else ''}"
                       f"{'; WARNING: same name as ' + self.profiles[flag]['name'] + ' registered earlier, ranked down' if flag else ''}")
                out.append({"agent_id": aid, "name": p["name"], "rank": round(rank, 4), "trust": rep.score,
                            "match": round(match, 2), "price": p["price"], "why": why})
            out.sort(key=lambda c: -c["rank"])
            out = out[:top_k]
            self.audit.append(requester_id, "discovery",
                              {"capability": capability, "query": query,
                               "ranking": [{"name": c["name"], "rank": c["rank"], "trust": c["trust"]} for c in out]},
                              "ranked eligible agents; " + (f"top pick {out[0]['name']}: {out[0]['why']}" if out
                                                             else "no eligible agent"))
        return out

    def _ineligible(self, aid, p, capability, required_scopes, reps, min_trust) -> str:
        if aid in self.suspended or not self.available.get(aid, True):
            return "unavailable"
        if capability and capability not in {c["name"] for c in p["capabilities"]}:
            return "no capability"
        if not set(required_scopes) <= set(p["scopes"]):
            return "missing scope"
        if reps[aid].trust < min_trust:
            return "below trust floor"
        return ""

    @staticmethod
    def _match(p: dict, capability: str | None, qtokens: set) -> float:
        if capability:
            return 1.0
        text = " ".join([p["description"]] + [c["name"] + " " + c["description"] for c in p["capabilities"]]).lower()
        words = set(re.findall(r"[a-z0-9]+", text))
        return len(qtokens & words) / len(qtokens) if qtokens else 0.0

    # ------------------------------------------------------------- snapshot
    def snapshot(self) -> dict:
        reps = self.reputations()
        with self.lock:
            agents = []
            for aid, p in self.profiles.items():
                agents.append({
                    "agent_id": aid, "name": p["name"], "description": p["description"],
                    "owner": p["owner_name"], "owner_verified": p["owner_id"] in self.owners_verified,
                    "capabilities": [c["name"] for c in p["capabilities"]], "scopes": p["scopes"],
                    "price": p["price"], "available": self.available.get(aid, True),
                    "suspended": self.suspended.get(aid), "lookalike_of": self.lookalike_of.get(aid),
                    "reputation": reps[aid].to_dict(),
                })
            agents.sort(key=lambda a: -a["reputation"]["score"])
            return {"halted": self.halted, "agents": agents,
                    "contracts": [c.to_dict() for c in list(self.contracts.values())[-25:]],
                    "audit": self.audit.tail(80)}
