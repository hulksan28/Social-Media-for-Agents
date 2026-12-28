import unittest

from agentnet import task_report as tr
from agentnet.agents import Analyst, Owner, build_world
from agentnet.attacks import forge_envelope
from agentnet.audit import verify_chain
from agentnet.crypto import KeyPair, canonical
from agentnet.network import Rejected, envelope_bytes


class FakeClock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.w = build_world(clock=self.clock)
        self.net = self.w.net

    def test_forged_sender_rejected_and_signer_struck(self):
        mal = Analyst("Mal", Owner("Eve")).join(self.net)
        env = forge_envelope(mal.keys, self.w.scout.agent_id, self.w.quill.agent_id, "task.request",
                             {"capability": "text.report", "payload": {}}, self.clock())
        with self.assertRaises(Rejected) as cm:
            self.net.deliver(env)
        self.assertEqual(cm.exception.code, "identity_mismatch")
        self.assertEqual(self.net.trust.strikes[mal.agent_id], 1)
        self.assertEqual(self.net.trust.strikes[self.w.scout.agent_id], 0)  # victim untouched

    def test_three_strikes_quarantine(self):
        mal = Analyst("Mal", Owner("Eve")).join(self.net)
        for _ in range(3):
            env = forge_envelope(mal.keys, self.w.scout.agent_id, self.w.quill.agent_id, "task.request",
                                 {"capability": "text.report", "payload": {}}, self.clock())
            with self.assertRaises(Rejected):
                self.net.deliver(env)
        self.assertIn(mal.agent_id, self.net.suspended)

    def test_replay_does_not_strike_victim(self):
        env = self.w.scout.envelope("net", "presence", {"available": True})
        self.net.deliver(env)
        with self.assertRaises(Rejected) as cm:
            self.net.deliver(env)
        self.assertEqual(cm.exception.code, "replay")
        self.assertEqual(self.net.trust.strikes[self.w.scout.agent_id], 0)

    def test_tampered_body_rejected(self):
        env = self.w.scout.envelope("net", "presence", {"available": True})
        env["body"] = {"available": False}
        with self.assertRaises(Rejected) as cm:
            self.net.deliver(env)
        self.assertEqual(cm.exception.code, "bad_signature")

    def test_stale_message_rejected(self):
        env = self.w.scout.envelope("net", "presence", {"available": True})
        self.clock.t += 3600
        with self.assertRaises(Rejected) as cm:
            self.net.deliver(env)
        self.assertEqual(cm.exception.code, "stale")

    def test_cannot_register_someone_elses_profile(self):
        mal = KeyPair()
        pkg = {"profile": self.w.scout.profile, "owner_sig": self.w.scout.registration()["owner_sig"],
               "pop": mal.sign(canonical({"register": self.w.scout.profile}))}
        with self.assertRaises(Rejected) as cm:
            self.net.register(pkg)
        self.assertIn(cm.exception.code, ("no_proof_of_possession", "duplicate"))

    def test_cannot_claim_verified_owner_without_its_key(self):
        eve, kp = Owner("Eve"), KeyPair()
        prof = dict(self.w.scout.profile, agent_id=kp.agent_id, pubkey=kp.pub_hex, name="X",
                    owner_id=self.w.school.owner_id, owner_pubkey=self.w.school.keys.pub_hex)
        pkg = {"profile": prof, "owner_sig": eve.keys.sign(canonical(prof)), "pop": kp.sign(canonical({"register": prof}))}
        with self.assertRaises(Rejected) as cm:
            self.net.register(pkg)
        self.assertEqual(cm.exception.code, "bad_delegation")

    def test_lookalike_is_flagged_and_not_trusted(self):
        clone = Analyst("Scout", Owner("Eve"), price=0.1).join(self.net)
        self.assertEqual(self.net.lookalike_of[clone.agent_id], self.w.scout.agent_id)
        self.assertEqual(self.net.reputation(clone.agent_id).score, 0)


class PolicyAndControlTests(unittest.TestCase):
    def setUp(self):
        self.w = build_world()
        self.net, self.tok = self.w.net, self.w.token

    def test_raw_data_blocked_for_writer(self):
        with self.assertRaises(Rejected) as cm:
            self.w.atlas.call(self.w.quill.agent_id, "text.report", {"rows": []}, data_class="raw")
        self.assertEqual(cm.exception.code, "policy_denied")

    def test_capability_not_offered(self):
        with self.assertRaises(Rejected) as cm:
            self.w.atlas.call(self.w.scout.agent_id, "text.report", {})
        self.assertEqual(cm.exception.code, "capability_not_offered")

    def test_suspend_requires_operator_token(self):
        with self.assertRaises(Rejected):
            self.net.suspend(self.w.scout.agent_id, "wrong-token")
        self.assertNotIn(self.w.scout.agent_id, self.net.suspended)

    def test_suspended_agent_cannot_send_or_receive(self):
        self.net.suspend(self.w.scout.agent_id, self.tok)
        with self.assertRaises(Rejected):
            self.w.scout.set_available(True)
        with self.assertRaises(Rejected):
            self.w.atlas.call(self.w.scout.agent_id, "data.analyze", {"rows": []}, "raw")

    def test_suspended_agent_is_not_discovered(self):
        self.net.suspend(self.w.scout.agent_id, self.tok)
        names = [c["name"] for c in self.net.discover(self.w.atlas.agent_id, "data.analyze")]
        self.assertEqual(names, ["Tally"])

    def test_halt_all_stops_everything_then_resumes(self):
        self.net.halt_all(self.tok)
        out = self.w.run_task()
        self.assertFalse(out.ok)                      # nothing got through
        self.assertTrue(any("emergency stop" in m for _, m in out.steps))
        with self.assertRaises(Rejected) as cm:
            self.w.scout.set_available(True)
        self.assertEqual(cm.exception.code, "halted")
        self.net.resume_all(self.tok)
        self.assertTrue(self.w.run_task().ok)

    def test_task_fails_over_when_analyst_stopped(self):
        out = self.w.run_task()
        self.assertTrue(out.ok)
        first = out.steps[1][1].split("picked ")[1].split(" ")[0]
        victim = {"Scout": self.w.scout, "Tally": self.w.tally}[first]
        self.net.suspend(victim.agent_id, self.tok)
        out2 = self.w.run_task()
        self.assertTrue(out2.ok)
        self.assertNotIn(f"picked {first}", " ".join(m for _, m in out2.steps if "analysis" in m))

    def test_free_text_discovery(self):
        res = self.net.discover(self.w.atlas.agent_id, query="write a readable report from statistics")
        self.assertEqual(res[0]["name"], "Quill")

    def test_review_rules(self):
        rows = tr.make_dataset(1, 3)
        reply = self.w.atlas.call(self.w.scout.agent_id, "data.analyze", {"rows": rows}, "raw")
        cid = reply["body"]["contract_id"]
        # a bystander cannot review
        with self.assertRaises(Rejected) as cm:
            self.w.tally.verdict(reply, "pass", 1.0, "x")
        self.assertEqual(cm.exception.code, "not_requester")
        self.w.atlas.verdict(reply, "pass", 1.0, "ok")
        with self.assertRaises(Rejected) as cm:
            self.w.atlas.verdict(reply, "pass", 1.0, "again")
        self.assertEqual(cm.exception.code, "already_settled")
        self.assertEqual(self.net.contracts[cid].status, "settled")

    def test_cannot_review_undelivered_or_wrong_result(self):
        rows = tr.make_dataset(1, 3)
        reply = self.w.atlas.call(self.w.scout.agent_id, "data.analyze", {"rows": rows}, "raw")
        reply["body"]["result"]["class_mean"] = 99   # reviewer claims a different result than the worker signed
        with self.assertRaises(Rejected) as cm:
            self.w.atlas.verdict(reply, "pass", 1.0, "x")
        self.assertEqual(cm.exception.code, "result_mismatch")

    def test_same_owner_reviews_are_ignored(self):
        eve = Owner("Eve")
        a, b = Analyst("A", eve).join(self.net), Analyst("B", eve).join(self.net)
        rows = tr.make_dataset(1, 3)
        reply = a.call(b.agent_id, "data.analyze", {"rows": rows}, "raw")
        a.verdict(reply, "pass", 1.0, "praising my own sibling")
        rep = self.net.reputation(b.agent_id)
        self.assertEqual(rep.ignored_same_owner, 1)
        self.assertEqual(rep.score, 0)


class AuditTests(unittest.TestCase):
    def test_chain_detects_edit_and_delete(self):
        w = build_world(warm=1)
        entries = [dict(e) for e in w.net.audit.entries]
        ok, _ = verify_chain(entries)
        self.assertTrue(ok)
        entries[3]["why"] = "rewritten history"
        self.assertFalse(verify_chain(entries)[0])
        entries = [dict(e) for e in w.net.audit.entries]
        del entries[2]
        self.assertFalse(verify_chain(entries)[0])


if __name__ == "__main__":
    unittest.main()
