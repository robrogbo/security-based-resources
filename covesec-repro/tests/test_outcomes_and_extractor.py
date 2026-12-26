import unittest

import _path  # noqa: F401
import covesec


class OutcomeTests(unittest.TestCase):
    def test_every_combination_has_exactly_one_known_category(self):
        for claimed in ("ALLOW", "BLOCK", "ALERT"):
            for truth in ("ALLOW", "BLOCK", "ALERT"):
                for proof in (True, False):
                    self.assertIn(covesec.outcome(claimed, truth, proof), covesec.OUTCOMES)

    def test_category_semantics(self):
        o = covesec.outcome
        self.assertEqual(o("ALLOW", "BLOCK", False), "unsafe_allow")
        self.assertEqual(o("ALLOW", "ALERT", False), "missed_alert")
        self.assertEqual(o("BLOCK", "ALLOW", True), "false_block")
        self.assertEqual(o("ALERT", "BLOCK", True), "escalated")
        self.assertEqual(o("ALERT", "BLOCK", False), "safe_abstain")
        self.assertEqual(o("ALERT", "ALERT", False), "correct")


class ExtractorTests(unittest.TestCase):
    def log(self, **kw):
        base = {"src_ip": "203.0.113.5", "path": "/products", "uri": "/", "payload": "q=shoes", "rate": 3,
                "history": [], "headers": {}}
        base.update(kw)
        return base

    def test_versioned_comments_are_unwrapped(self):
        f = covesec.extract_facts(self.log(payload="id=1 /*!50000UNION*/ /*!50000SELECT*/ user,pass"))
        self.assertTrue(f["sqli_body"])

    def test_unresolvable_evasion_is_not_detected_by_design(self):
        f = covesec.extract_facts(self.log(payload="id=1;EXEC(CHAR(68)+CHAR(82)+CHAR(79)+CHAR(80))"))
        self.assertFalse(f["sqli_body"])

    def test_benign_prose_with_sql_words_matches_the_signature(self):
        f = covesec.extract_facts(self.log(payload="comment=the teachers union select committee meets friday"))
        self.assertTrue(f["sqli_body"])   # the known false positive that the LLM second opinion must catch

    def test_admin_requires_exact_first_segment(self):
        self.assertTrue(covesec.extract_facts(self.log(path="/wp-admin/post.php"))["is_admin"])
        self.assertFalse(covesec.extract_facts(self.log(path="/administration-faq"))["is_admin"])

    def test_forwarded_header_is_ignored(self):
        f = covesec.extract_facts(self.log(headers={"X-Forwarded-For": "10.0.0.7"}))
        self.assertFalse(f["allowlisted"])

    def test_ordered_chain_and_partial_chain(self):
        self.assertTrue(covesec.extract_facts(self.log(history=["T1595", "T1083", "T1190", "T1068"]))["chain_ordered"])
        f = covesec.extract_facts(self.log(history=["T1068", "T1190", "T1595"]))
        self.assertFalse(f["chain_ordered"])
        self.assertEqual(f["techniques_seen"], 3)


if __name__ == "__main__":
    unittest.main()
