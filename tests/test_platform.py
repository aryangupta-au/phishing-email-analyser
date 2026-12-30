import unittest
from helpers import PHISH, make_email
from phishing_analyser.services.platform import Platform, WorkflowError


class PlatformTests(unittest.TestCase):
    def setUp(self):
        self.platform = Platform(":memory:")

    def import_legit(self, **kwargs):
        return self.platform.import_email(make_email(), "legit.eml", **kwargs)["case"]

    def test_import_persists_case(self):
        case = self.import_legit()
        self.assertEqual(case["status"], "new")
        self.assertEqual(case["verdict"], "Low risk")
        self.assertEqual(len(self.platform.list_cases()), 1)

    def test_malformed_import_quarantined_not_raised(self):
        outcome = self.platform.import_email(b"not an email", "bad.eml")
        self.assertTrue(outcome["quarantined"])
        self.assertEqual(len(self.platform.list_quarantine()), 1)
        self.assertEqual(len(self.platform.list_cases()), 0)

    def test_import_many_counts(self):
        outcome = self.platform.import_many(
            [("a.eml", make_email()), ("b.eml", PHISH), ("c.eml", b"junk")])
        self.assertEqual(outcome["imported"], 2)
        self.assertEqual(outcome["quarantined"], 1)
        self.assertEqual(len(outcome["cases"]), 2)

    def test_list_filters(self):
        self.import_legit()
        self.platform.import_email(PHISH, "phish.eml")
        self.assertEqual(len(self.platform.list_cases(min_score=70)), 1)
        self.assertEqual(len(self.platform.list_cases(verdict="Low risk")), 1)
        self.assertEqual(len(self.platform.list_cases(status="closed")), 0)

    def test_cases_sorted_by_score_desc(self):
        self.import_legit()
        self.platform.import_email(PHISH, "phish.eml")
        scores = [c["score"] for c in self.platform.list_cases()]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_status_workflow_happy_path(self):
        case = self.import_legit()
        case = self.platform.update_status(case["id"], "triaging")
        case = self.platform.update_status(case["id"], "benign")
        case = self.platform.update_status(case["id"], "closed")
        self.assertEqual(case["status"], "closed")
        case = self.platform.update_status(case["id"], "triaging")  # reopen
        self.assertEqual(case["status"], "triaging")

    def test_invalid_transition_rejected(self):
        case = self.import_legit()
        with self.assertRaises(WorkflowError):
            self.platform.update_status(case["id"], "closed")

    def test_unknown_status_rejected(self):
        case = self.import_legit()
        with self.assertRaises(WorkflowError):
            self.platform.update_status(case["id"], "banana")

    def test_missing_case_rejected(self):
        with self.assertRaises(WorkflowError):
            self.platform.get_case(9999)

    def test_assign_and_empty_assign(self):
        case = self.import_legit()
        self.assertEqual(self.platform.assign(case["id"], "aryan")["assignee"], "aryan")
        with self.assertRaises(WorkflowError):
            self.platform.assign(case["id"], "  ")

    def test_notes(self):
        case = self.import_legit()
        updated = self.platform.add_note(case["id"], "aryan", "Checked headers, benign.")
        self.assertEqual(len(updated["notes"]), 1)
        self.assertEqual(updated["notes"][0]["author"], "aryan")
        with self.assertRaises(WorkflowError):
            self.platform.add_note(case["id"], "aryan", "   ")

    def test_list_add_remove_and_effect(self):
        self.platform.add_list_entry("block", "ExampleBank.com.au", "test")
        case = self.import_legit()
        self.assertGreaterEqual(case["score"], 85)
        entries = self.platform.list_entries("block")
        self.assertEqual(entries[0]["value"], "examplebank.com.au")
        self.assertTrue(self.platform.remove_list_entry(entries[0]["id"]))
        self.assertFalse(self.platform.remove_list_entry(entries[0]["id"]))

    def test_list_duplicate_updates_reason(self):
        first = self.platform.add_list_entry("allow", "example.com", "one")
        second = self.platform.add_list_entry("allow", "example.com", "two")
        self.assertEqual(first["id"], second["id"])
        self.assertEqual(self.platform.list_entries("allow")[0]["reason"], "two")

    def test_invalid_list_kind(self):
        with self.assertRaises(WorkflowError):
            self.platform.add_list_entry("maybe", "example.com")

    def test_analyse_only_does_not_persist(self):
        result = self.platform.analyse_only(PHISH)
        self.assertGreaterEqual(result["score"], 70)
        self.assertEqual(len(self.platform.list_cases()), 0)

    def test_stats(self):
        self.platform.import_email(make_email(), "a.eml", now="2026-12-26T09:00:00+00:00")
        self.platform.import_email(PHISH, "b.eml", now="2026-12-26T10:00:00+00:00")
        self.platform.import_email(PHISH, "c.eml", now="2026-12-27T10:00:00+00:00")
        stats = self.platform.stats()
        self.assertEqual(stats["totals"]["cases"], 3)
        self.assertEqual(stats["verdict_counts"]["Low risk"], 1)
        self.assertEqual(stats["top_sender_domains"][0]["n"], 2)
        trend = {row["day"]: row for row in stats["trend_by_day"]}
        self.assertEqual(trend["2026-12-26"]["n"], 2)
        self.assertEqual(trend["2026-12-26"]["risky"], 1)
        self.assertEqual(trend["2026-12-27"]["risky"], 1)

    def test_audit_log_records_actions(self):
        case = self.import_legit()
        self.platform.update_status(case["id"], "triaging", actor="aryan")
        actions = [row["action"] for row in self.platform.list_audit()]
        self.assertIn("import", actions)
        self.assertIn("status_change", actions)


if __name__ == "__main__":
    unittest.main()
