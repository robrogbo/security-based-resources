import json
import os
import unittest

import _path  # noqa: F401
import flow_induce as fi
import flows

ROOT = _path.ROOT


class FlowLibraryTests(unittest.TestCase):
    def test_json_round_trip_preserves_decisions(self):
        ev = fi._mock_events(1200, seed=3)
        tr, ca, va = fi.split3(ev)
        lib, _, _ = fi.select_library(tr, ca, va, prevalence={"Benign": 6000, "Bot": 500, "DoS-slow": 800, "FTP-Brute": 900, "Infilt": 200},
                                      depths=(4,), min_leaves=(10,), tau_allows=(0.9,), tau_blocks=(0.7,), verbose=False)
        lib2 = fi.library_from_json(json.loads(json.dumps(fi.library_to_json(lib))))
        for e in va:
            a = flows.build_flow_package(e, lib.params, lib.rules, lib.extract)
            b = flows.build_flow_package(e, lib2.params, lib2.rules, lib2.extract)
            self.assertEqual((a["claimed_action"], a["claimed_rule"]), (b["claimed_action"], b["claimed_rule"]))

    def test_archived_selected_library_has_expected_shape(self):
        lj = json.load(open(os.path.join(ROOT, "data", "results", "flows", "flows_library.json")))["induced"]
        lib = fi.library_from_json(lj)
        self.assertEqual(len(lib.rules), 8)
        self.assertEqual(sum(r.action == "ALLOW" for r in lib.rules), 1)
        prios = [r.prio for r in lib.rules]
        self.assertEqual(len(prios), len(set(prios)))            # unique priorities
        strict = fi.library_from_json(json.load(open(os.path.join(ROOT, "data", "results", "flows", "flows_strict_library.json"))))
        self.assertEqual(sum(r.action == "ALLOW" for r in strict.rules), 0)

    def test_empty_library_always_abstains(self):
        lib = fi.Library([], {}, ["rate"], {}, {})
        ev = fi._mock_events(50, seed=1)[0]
        pkg = flows.build_flow_package(ev, lib.params, lib.rules, lib.extract)
        self.assertEqual((pkg["claimed_action"], pkg["claimed_rule"]), ("ALERT", None))


class ArchiveConsistencyTests(unittest.TestCase):
    def test_llm_primary_records_have_no_unsafe_final_decisions(self):
        for tag in ("qwen25_7b", "llama31_8b"):
            rec = json.load(open(os.path.join(ROOT, "data", "results", "llm", f"test_{tag}_v3_factored_raw.json")))
            self.assertEqual(len(rec), 250)
            import covesec
            cats = {covesec.outcome(r["final"], r["gt"], r["has_proof"]) for r in rec}
            self.assertTrue(cats <= {"correct", "safe_abstain", "escalated"}, cats)

    def test_all_configurations_use_identical_events(self):
        ref = None
        for tag in ("qwen25_7b", "llama31_8b"):
            allr = json.load(open(os.path.join(ROOT, "data", "results", "llm", f"test_{tag}_v3_all.json")))
            for cfg in (("factored", "raw"), ("factored", "raw+norm"), ("joint", "raw")):
                seq = [(r["kind"], r["gt"]) for r in allr if (r["mode"], r["view"]) == cfg]
                self.assertEqual(len(seq), 250)
                ref = ref or seq
                self.assertEqual(seq, ref)


if __name__ == "__main__":
    unittest.main()
