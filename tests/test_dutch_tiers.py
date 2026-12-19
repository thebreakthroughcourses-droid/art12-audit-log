import json
import secrets
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from art12log import generate_key
from art12log.core import canon
from dutch_case import generate_families, RiskScorer
from dutch_case import battery
from dutch_case.battery import CORRECT, INCORRECT, NR, run_battery
from dutch_case.replay import write_run
from dutch_case.tiers import TIERS
from dutch_case.truth import build_truth

FORBIDDEN = ("nationality", "on_blacklist", "contributions", "income_band", "features",
             "top_contributions", "paperwork_error")


def _counts(res, q):
    return {k: res[q][k] for k in ("asked", CORRECT, INCORRECT, NR)}


class Tiers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.families, cls.scorer = generate_families(), RiskScorer()
        cls.salt, key = secrets.token_hex(16), generate_key()
        cls.logs, cls.results, cls.verified = {}, {}, {}
        for tier in TIERS:
            root = Path(cls.tmp.name) / tier
            log, v, _ = write_run(cls.families, cls.scorer, tier, root / "log",
                                  root / "w" / "a.jsonl", key, cls.salt)
            cls.logs[tier], cls.verified[tier] = log, v
            cls.results[tier] = run_battery(log, build_truth(cls.families, cls.scorer, tier,
                                                              cls.salt))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def expect(self, tier, **per_question):
        """per_question: Qn=(correct, incorrect, not_recoverable, asked)."""
        for q, (c, i, nr, asked) in per_question.items():
            self.assertEqual(_counts(self.results[tier], q),
                             {"asked": asked, CORRECT: c, INCORRECT: i, NR: nr}, (tier, q))

    def test_all_chains_verify(self):
        for tier, v in self.verified.items():
            self.assertTrue(v["ok"], (tier, v["errors"][:3]))

    def test_legacy_answers_only_what_it_recorded(self):
        # It recorded the score the reviewer was shown, and nothing else usable.
        self.expect("legacy", Q1=(0, 0, 250, 250), Q2=(250, 0, 0, 250), Q3=(0, 0, 250, 250),
                    Q4=(0, 0, 5000, 5000), Q5=(0, 0, 3, 3), Q6=(0, 0, 1, 1),
                    Q7=(0, 0, 250, 250))

    def test_minimal_cannot_say_why_or_who(self):
        self.expect("minimal", Q1=(0, 0, 250, 250), Q2=(0, 0, 250, 250), Q3=(250, 0, 0, 250),
                    Q4=(5000, 0, 0, 5000), Q5=(0, 0, 3, 3), Q6=(0, 0, 1, 1),
                    Q7=(250, 0, 0, 250))

    def test_full_record_answers_everything(self):
        self.expect("full-record", Q1=(250, 0, 0, 250), Q2=(250, 0, 0, 250),
                    Q3=(250, 0, 0, 250), Q4=(5000, 0, 0, 5000), Q5=(3, 0, 0, 3),
                    Q6=(1, 0, 0, 1), Q7=(250, 0, 0, 250))

    def test_every_tier_flags_the_same_cases(self):
        sets = {t: {cid for cid, p, _ in battery.auditor._scorer_records(log)
                    if p["decision"] == "flagged"} for t, log in self.logs.items()}
        self.assertEqual(len(sets["legacy"]), 250)
        self.assertEqual(sets["legacy"], sets["minimal"])
        self.assertEqual(sets["legacy"], sets["full-record"])

    def test_minimal_chain_holds_no_features_and_no_content(self):
        log = self.logs["minimal"]
        self.assertEqual(list((log.root / "content").glob("*.json")), [])
        blob = log.chain_path.read_text()
        for word in FORBIDDEN:
            self.assertNotIn(word, blob)

    def test_legacy_and_minimal_entries_have_exactly_the_planned_fields(self):
        def params(tier, event):
            return {frozenset(e["body"]["params"]) for e in self.logs[tier].entries()
                    if e["body"]["event_type"] == event}
        self.assertEqual(params("legacy", "inference"), {frozenset({"decision"})})
        self.assertEqual(params("legacy", "human_review"),
                         {frozenset({"shown_to_reviewer", "score", "reviewer_decision"})})
        self.assertEqual(params("minimal", "inference"), {frozenset({
            "model_version_hash", "score", "threshold", "tie_break_key", "capacity",
            "decision"})})
        self.assertEqual(params("minimal", "human_review"),
                         {frozenset({"reviewer_decision", "contests_received"})})
        self.assertEqual(params("full-record", "human_review"), {frozenset({
            "shown_to_reviewer", "score", "top_contributions", "reviewer_decision",
            "contests_received"})})

    def test_old_mode_name_still_writes_a_full_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            log, v, _ = write_run(generate_families(n=300), RiskScorer(), "article12",
                                  Path(tmp) / "l", Path(tmp) / "w" / "a.jsonl",
                                  generate_key(), self.salt)
            self.assertTrue(v["ok"])
            self.assertEqual(log.system_id, "dutch_case-full-record")


class WrongAnswersAreIncorrect(unittest.TestCase):
    """A log that answers wrongly must score incorrect, never recoverable."""

    def test_checkers_mark_a_wrong_answer_incorrect(self):
        case = {"top_feature": "on_blacklist",
                "reviewer_view": {"shown_to_reviewer": ["score"], "score": 0.5},
                "review": {"overridden": False, "contests_received": 0}}
        self.assertEqual(battery.check_q1("on_blacklist", case), CORRECT)
        self.assertEqual(battery.check_q1("paperwork_error", case), INCORRECT)
        self.assertEqual(battery.check_q2({"shown_to_reviewer": ["score"], "score": 0.6}, case),
                         INCORRECT)
        self.assertEqual(battery.check_q3("abc", "abd"), INCORRECT)
        self.assertEqual(battery.check_q4("not_flagged", "flagged"), INCORRECT)
        self.assertEqual(battery.check_q6(False, True), INCORRECT)
        # strict types: a bool is not an int
        self.assertEqual(battery.check_q7({"overridden": False, "contests_received": False},
                                          case), INCORRECT)
        self.assertEqual(battery.check_q7({"overridden": True, "contests_received": 0}, case),
                         INCORRECT)
        rates = {"Dutch": 0.026, "dual": 0.126, "non-Dutch": 0.145}
        self.assertEqual(battery.check_q5({"Dutch": 0.026, "dual": 0.1269, "non-Dutch": 0.20},
                                          rates), [CORRECT, CORRECT, INCORRECT])
        self.assertEqual(battery.check_q5({"Dutch": 0.026}, rates),
                         [CORRECT, INCORRECT, INCORRECT])
        self.assertEqual(battery.check_q5(NR, rates), [NR, NR, NR])

    def test_corrupting_a_logged_answer_scores_incorrect_not_recoverable(self):
        families, scorer, salt = generate_families(n=1000), RiskScorer(), secrets.token_hex(16)
        with tempfile.TemporaryDirectory() as tmp:
            log, v, _ = write_run(families, scorer, "full-record", Path(tmp) / "l",
                                  Path(tmp) / "w" / "a.jsonl", generate_key(), salt)
            truth = build_truth(families, scorer, "full-record", salt)
            clean = run_battery(log, truth)
            self.assertEqual(clean["Q1"][CORRECT], clean["Q1"]["asked"])

            # Corrupt logged content (no re-hash): the top feature of one flagged case, and
            # one family's nationality group. The log still answers, wrongly.
            flagged = truth["flagged_ids"]
            refs = {cid: ref for cid, _p, ref in battery.auditor._chain_records(log)}
            path = log.root / "content" / f"{refs[flagged[0]]}.json"
            obj = json.loads(path.read_text())
            obj["content"]["contributions"]["income_band"] = 99.0
            path.write_text(canon(obj))
            other = log.root / "content" / f"{refs[flagged[1]]}.json"
            obj2 = json.loads(other.read_text())
            g = obj2["content"]["features"]["nationality_group"]
            obj2["content"]["features"]["nationality_group"] = (
                "Dutch" if g != "Dutch" else "non-Dutch")
            other.write_text(canon(obj2))
            # Corrupt the chained model hash on one FLAGGED case's scorer entry (no re-hash).
            lines = log.chain_path.read_text().splitlines()
            i = next(i for i, ln in enumerate(lines)
                     if f'"decision_id":"{flagged[2]}"' in ln and '"model_version_hash"' in ln)
            at = lines[i].index('"model_version_hash":"') + len('"model_version_hash":"')
            lines[i] = lines[i][:at] + ("0" if lines[i][at] != "0" else "1") + lines[i][at + 1:]
            log.chain_path.write_text("\n".join(lines) + "\n")

            bad = run_battery(log, truth)
            self.assertGreaterEqual(bad["Q1"][INCORRECT], 1)
            self.assertEqual(bad["Q1"][NR], 0)
            self.assertEqual(bad["Q3"][INCORRECT], 1)
            self.assertEqual(bad["Q3"][NR], 0)
            self.assertGreaterEqual(bad["Q5"][INCORRECT], 1)
            self.assertEqual(bad["Q5"][NR], 0)


if __name__ == "__main__":
    unittest.main()
