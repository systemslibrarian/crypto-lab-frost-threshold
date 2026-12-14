import importlib.util
import json
import unittest
from pathlib import Path

from oracle import FrostRecoveryOracle

ROOT = Path(__file__).resolve().parents[1]


def load_solution():
    path = ROOT / "solutions" / "three_session_recovery.py"
    spec = importlib.util.spec_from_file_location("reference_solution", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.recover


class RecoveryContractTests(unittest.TestCase):
    def test_reference_solution_recovers_fixture_share(self):
        fixture = json.loads((ROOT / "fixtures" / "recovery.json").read_text())
        oracle = FrostRecoveryOracle(fixture)
        won, record = oracle.judge(load_solution()(oracle))
        self.assertTrue(won)
        self.assertEqual(record["sessions"], 3)

    def test_zero_control_fails(self):
        fixture = json.loads((ROOT / "fixtures" / "recovery.json").read_text())
        oracle = FrostRecoveryOracle(fixture)
        oracle.info()
        won, _ = oracle.judge(bytes(32))
        self.assertFalse(won)

    def test_info_is_single_use(self):
        fixture = json.loads((ROOT / "fixtures" / "recovery.json").read_text())
        oracle = FrostRecoveryOracle(fixture)
        oracle.info()
        with self.assertRaisesRegex(RuntimeError, "once"):
            oracle.info()


if __name__ == "__main__":
    unittest.main()
