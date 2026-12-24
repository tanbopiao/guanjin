"""关津算子行为测试。"""

import unittest
from guanjin.core import GuanjinGate, GuanjinError


class TestGuanjin(unittest.TestCase):
    def setUp(self):
        self.now = [1000.0]
        self.gate = GuanjinGate(clock=lambda: self.now[0])
        self.pass_ = self.gate.register_node("手机节点", ["read", "write"], ttl=100.0)

    def test_validate_ok(self):
        result = self.gate.validate(self.pass_["token"], "read")
        self.assertTrue(result["ok"])
        self.assertEqual(result["node"], "手机节点")

    def test_unknown_token(self):
        with self.assertRaises(GuanjinError):
            self.gate.validate("gi_forged", "read")

    def test_expired_token(self):
        self.now[0] += 101.0
        with self.assertRaises(GuanjinError):
            self.gate.validate(self.pass_["token"], "read")

    def test_scope_enforced(self):
        with self.assertRaises(GuanjinError):
            self.gate.validate(self.pass_["token"], "admin")

    def test_revoke_blocks(self):
        self.gate.revoke("手机节点", "疑似失窃")
        with self.assertRaises(GuanjinError):
            self.gate.validate(self.pass_["token"], "read")

    def test_revoke_requires_reason(self):
        with self.assertRaises(GuanjinError):
            self.gate.revoke("手机节点", "  ")

    def test_duplicate_registration(self):
        with self.assertRaises(GuanjinError):
            self.gate.register_node("手机节点", ["read"])

    def test_rotate_invalidates_old(self):
        new_pass = self.gate.rotate_pass("手机节点", ttl=100.0)
        with self.assertRaises(GuanjinError):
            self.gate.validate(self.pass_["token"], "read")
        self.assertTrue(self.gate.validate(new_pass["token"], "write"))

    def test_ledger_records_denials(self):
        try:
            self.gate.validate("gi_forged", "read")
        except GuanjinError:
            pass
        kinds = [e["kind"] for e in self.gate.ledger()]
        self.assertIn("denied", kinds)


if __name__ == "__main__":
    unittest.main()
