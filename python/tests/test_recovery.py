import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from oracle import MESSAGES, game_from_fixture  # noqa: E402


def load_solution():
    path = ROOT / "solutions" / "three_session_recovery.py"
    spec = importlib.util.spec_from_file_location("reference_solution", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.recover


def fixture():
    return json.loads((ROOT / "fixtures" / "recovery.json").read_text(encoding="utf-8"))


class RecoveryContractTests(unittest.TestCase):
    def test_reference_solution_recovers_fixture_share(self):
        game = game_from_fixture(fixture())
        answer = load_solution()(game)
        self.assertEqual(int.from_bytes(answer, "little"), int(fixture()["expected"]["share"]))
        result = game.finish(answer)
        self.assertTrue(result.won)
        self.assertEqual(result.record["sessions"], 3)

    def test_zero_control_fails(self):
        game = game_from_fixture(fixture())
        game.info()
        result = game.finish(bytes(32))
        self.assertFalse(result.won)
        self.assertEqual(result.title, MESSAGES["results"]["zero"]["title"])

    def test_info_is_single_use(self):
        game = game_from_fixture(fixture())
        game.info()
        with self.assertRaisesRegex(RuntimeError, "only once"):
            game.info()

    def test_a_changed_fixture_is_refused(self):
        changed = fixture()
        changed["expected"]["share"] = "88"
        with self.assertRaisesRegex(ValueError, "fixture does not match"):
            game_from_fixture(changed)


if __name__ == "__main__":
    unittest.main()
