import hashlib
import json
import unittest

from demo import TrustSystem


class DemoTests(unittest.TestCase):
    def test_unverified_tool_suspends_and_guard_denies_until_remediation(self):
        system = TrustSystem("a", {"known"}, {"known"})
        self.assertEqual(system.reassess(), "ACTIVE")
        self.assertTrue(system.invoke("known"))
        system.attach_tool("unknown")
        self.assertEqual(system.status, "SUSPENDED")
        self.assertFalse(system.invoke("unknown"))
        self.assertFalse(system.invoke("known"))
        system.remove_tool("unknown")
        self.assertEqual(system.status, "ACTIVE")
        self.assertTrue(system.invoke("known"))
        self.assertEqual([e["payload"]["status"] for e in system.evidence if e["payload"]["event"] == "trust-state-change"], ["ACTIVE", "SUSPENDED", "ACTIVE"])

    def test_evidence_checksum_and_evaluator_scope(self):
        system = TrustSystem("a", set(), set())
        system.reassess()
        with self.assertRaises(PermissionError):
            system.evaluator_view("other")
        records = system.evaluator_view("a")
        self.assertEqual(len(records), 1)
        payload = json.dumps(records[0]["payload"], sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(records[0]["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(system.evidence[-1]["payload"]["event"], "evaluator-access")


if __name__ == "__main__":
    unittest.main()
