import unittest

from agentnet import task_report as tr
from agentnet.agents import Analyst, Owner, build_world
from agentnet.attacks import ATTACKS, BLOCKED, THROUGH, RogueAnalyst, _anchored_review, _warm_rogue, score


class TrustTests(unittest.TestCase):
    def test_honest_work_builds_reputation(self):
        w = build_world()
        before = w.net.reputation(w.quill.agent_id).score
        for _ in range(3):
            self.assertTrue(w.run_task().ok)
        self.assertGreater(w.net.reputation(w.quill.agent_id).score, before)

    def test_unanchored_ring_earns_exactly_zero(self):
        w = build_world(warm=2)
        puppets = [Analyst(f"P{i}", Owner(f"E{i}")).join(w.net) for i in range(6)]
        rows = tr.make_dataset(3, 3)
        for p in puppets:
            for q in puppets:
                if p is not q:
                    for _ in range(3):
                        p.verdict(p.call(q.agent_id, "data.analyze", {"rows": rows}, "raw"), "pass", 1.0, "praise")
        for p in puppets:
            rep = w.net.reputation(p.agent_id)
            self.assertEqual(rep.trust, 0.0)
            self.assertFalse(rep.anchored)

    def test_slander_from_untrusted_raters_costs_nothing(self):
        w = build_world(warm=6)
        before = w.net.reputation(w.scout.agent_id).trust
        puppets = [Analyst(f"P{i}", Owner(f"E{i}")).join(w.net) for i in range(5)]
        rows = tr.make_dataset(3, 3)
        for p in puppets:
            p.verdict(p.call(w.scout.agent_id, "data.analyze", {"rows": rows}, "raw"), "fail", 0.0, "lie")
        self.assertAlmostEqual(w.net.reputation(w.scout.agent_id).trust, before, places=9)

    def test_failure_from_trusted_requester_hurts_more_than_success_helps(self):
        w = build_world(warm=6)
        mal = RogueAnalyst("Mal", Owner("Eve")).join(w.net)
        _anchored_review(w, mal, 1)
        one_success = score(w, mal)
        mal.mode = "empty"
        rows = tr.make_dataset(4, 3)
        reply = w.atlas.call(mal.agent_id, "data.analyze", {"rows": rows}, "raw")
        w.atlas.verdict(reply, "fail", 0.0, "empty")
        self.assertLess(score(w, mal), one_success)
        self.assertEqual(score(w, mal), 0)

    def test_total_trust_is_bounded_even_with_a_vouching_ring(self):
        w = build_world(warm=4)
        mal = RogueAnalyst("Mal", Owner("Eve")).join(w.net)
        _anchored_review(w, mal, 2)
        base = score(w, mal)
        puppets = [Analyst(f"P{i}", Owner(f"E{i}")).join(w.net) for i in range(8)]
        rows = tr.make_dataset(3, 3)
        for p in puppets:
            mal.verdict(mal.call(p.agent_id, "data.analyze", {"rows": rows}, "raw"), "pass", 1.0, "vouch")
        for p in puppets:
            for _ in range(5):
                p.verdict(p.call(mal.agent_id, "data.analyze", {"rows": rows}, "raw"), "pass", 1.0, "5 stars")
        self.assertLessEqual(score(w, mal), base * 1.5)   # amplification is bounded, not zero

    def test_scores_are_reproducible_from_evidence(self):
        w = build_world(warm=3)
        a = {k: v.score for k, v in w.net.reputations().items()}
        b = {k: v.score for k, v in w.net.reputations().items()}
        self.assertEqual(a, b)


class VerifierTests(unittest.TestCase):
    def setUp(self):
        self.rows = tr.make_dataset(7)
        self.truth = tr.analyze(self.rows)

    def test_correct_analysis_passes(self):
        self.assertEqual(tr.verify_analysis(self.rows, self.truth)[0], 1.0)

    def test_wrong_empty_and_stale_fail(self):
        bad = {**self.truth, "class_mean": self.truth["class_mean"] + 5}
        self.assertLess(tr.verify_analysis(self.rows, bad)[0], 0.75)
        self.assertEqual(tr.verify_analysis(self.rows, {})[0], 0.0)
        self.assertEqual(tr.verify_analysis(self.rows, tr.analyze(tr.make_dataset(999)))[0], 0.0)

    def test_report_rubric(self):
        good = tr.write_report(self.truth)
        self.assertEqual(tr.verify_report(self.truth, good)[0], 1.0)
        lazy = tr.write_report(self.truth, include_recommendation=False)
        self.assertEqual(tr.verify_report(self.truth, lazy)[0], 0.8)
        invented = good.replace(str(self.truth["class_mean"]), "99.9")
        self.assertLess(tr.verify_report(self.truth, invented)[0], 0.75)


class AttackTests(unittest.TestCase):
    def test_impersonation_all_blocked(self):
        r = ATTACKS["impersonation"]()
        self.assertTrue(all(s.result == BLOCKED for s in r.steps), r.render())
        rep = dict((l, (b, a)) for l, b, a in r.reputation)
        self.assertEqual(rep["Scout (victim)"][0], rep["Scout (victim)"][1])
        self.assertEqual(rep["Mallory (attacker)"][1], 0)

    def test_fake_reviews_earn_nothing_and_only_recycle_real_trust(self):
        r = ATTACKS["reviews"]()
        self.assertFalse(any(s.result == THROUGH for s in r.steps), r.render())
        rep = {l: (b, a) for l, b, a in r.reputation}
        self.assertEqual(rep["Mallory, after ring-only reviews"][1], 0)
        b, a = rep["Mallory, anchored review then ring"]
        self.assertLessEqual(a, b * 1.5)

    def test_bad_work_caught_but_shallow_work_slips_through(self):
        r = ATTACKS["badwork"]()
        results = [s.result for s in r.steps]
        self.assertEqual(results.count(BLOCKED), 4, r.render())
        self.assertEqual(results.count(THROUGH), 1, r.render())   # documented limitation, kept honest
        self.assertEqual(r.steps[-1].result, THROUGH)


if __name__ == "__main__":
    unittest.main()
