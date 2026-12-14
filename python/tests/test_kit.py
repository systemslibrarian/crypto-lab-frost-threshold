import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from oracle import ORDER, Oracle, public_share  # noqa: E402


def load_recover(relative):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.recover


VALUES = [5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67]


class KitTests(unittest.TestCase):
    def test_worked_solution_recovers_fresh_and_deterministic_shares(self):
        recover = load_recover("solutions/three_session_recovery.py")
        fixed = Oracle(VALUES, target_index=2)
        self.assertTrue(fixed.check(recover(fixed)))
        for _ in range(3):
            oracle = Oracle()
            self.assertTrue(oracle.check(recover(oracle)))

    def test_starter_is_a_losing_control(self):
        recover = load_recover("starters/recover.py")
        oracle = Oracle(VALUES, target_index=2)
        self.assertFalse(oracle.check(recover(oracle)))

    def test_contract_has_three_distinct_nonsingular_public_rows(self):
        info = Oracle(VALUES, target_index=2).info()
        self.assertEqual(int.from_bytes(info["order"], "little"), ORDER)
        self.assertEqual(len(info["sessions"]), 3)
        self.assertEqual(len({session["message"] for session in info["sessions"]}), 3)
        self.assertIn(info["target_id"], info["signing_set"])
        rows = [
            (
                1,
                int.from_bytes(session["rho"], "little"),
                int.from_bytes(session["challenge"], "little"),
            )
            for session in info["sessions"]
        ]
        a, b, c = rows
        determinant = (
            a[0] * (b[1] * c[2] - b[2] * c[1])
            - a[1] * (b[0] * c[2] - b[2] * c[0])
            + a[2] * (b[0] * c[1] - b[1] * c[0])
        ) % ORDER
        self.assertNotEqual(determinant, 0)
        self.assertEqual(len(rows[:2]), 2)
        self.assertEqual(len(rows[0]), 3)

    def test_public_contract_does_not_leak_the_share_or_nonce_scalars(self):
        info = Oracle(VALUES, target_index=2).info()
        keys = set(info)
        keys.update(key for session in info["sessions"] for key in session)
        self.assertFalse({"secret", "share", "d", "e"} & keys)
        self.assertEqual(info["verification_share"], public_share(125))

    def test_rules_fail_closed(self):
        oracle = Oracle(VALUES, target_index=2)
        oracle.info()
        with self.assertRaisesRegex(RuntimeError, "exactly once"):
            oracle.info()
        with self.assertRaisesRegex(TypeError, "exactly 32"):
            oracle.check(b"short")
        self.assertFalse(Oracle(VALUES, 2).check(bytes(32)))
        self.assertFalse(Oracle(VALUES, 2).check(ORDER.to_bytes(32, "little")))
        with self.assertRaisesRegex(ValueError, "target index"):
            Oracle(VALUES, 5)


if __name__ == "__main__":
    unittest.main()
