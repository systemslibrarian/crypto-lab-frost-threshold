import contextlib
import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import oracle  # noqa: E402
import run_game  # noqa: E402
from oracle import (  # noqa: E402
    EXERCISES,
    MESSAGES,
    ORDER,
    FrostShareRecoveryGame,
    create_game,
    game_from_fixture,
    public_share,
)

VALUES = [5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67]
# With VALUES and target index 2: f(x) = 5 + 7x + 11x^2, target 3, share f(3) = 125,
# reused nonce pair (d, e) = (13, 17).
FIXED_SHARE = 125
FIXED_NONCES = (13, 17)

SOLUTION = (ROOT / "solutions" / "three_session_recovery.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "recover.py").read_text(encoding="utf-8")
# The control: the solution with its key idea removed. It uses the plain Schnorr
# nonce-reuse algebra on two sessions and forgets the binding nonce e.
SOLVE_LINE = "_hiding_nonce, _binding_nonce, weighted_share = _solve(rows, values, modulus)"
CONTROL = SOLUTION.replace(
    SOLVE_LINE,
    "weighted_share = (values[0] - values[1]) * _inverse(rows[0][2] - rows[1][2], modulus) % modulus",
)


def load(source, name="recover"):
    namespace = {"__name__": "student_test"}
    exec(compile(source, "<test program>", "exec"), namespace)
    return namespace[name]


def fixture():
    return json.loads((ROOT / "fixtures" / "recovery.json").read_text(encoding="utf-8"))


def fixed_game(**options):
    return FrostShareRecoveryGame(VALUES, target_index=2, **options)


def play(source, games, time_limit=run_game.TIME_LIMIT_SECONDS):
    """Run a program with run_game.py's separate process; return results and what it printed."""
    with tempfile.TemporaryFile("w+", encoding="utf-8") as printed:
        try:
            with run_game.Runner(source, time_limit=time_limit, output=printed) as runner:
                results = [runner.play(game) for game in games]
        finally:
            printed.seek(0)
            play.printed = printed.read()
    return results, play.printed


# Looks for the game itself (its class, or a dictionary with the game's field types),
# never for key names alone: interpreters keep tables of names that a search would find.
SEARCH = '''
import gc, sys

def find_game():
    for item in gc.get_objects():
        if type(item).__name__ == "FrostShareRecoveryGame":
            return "class"
        if isinstance(item, dict) and isinstance(item.get("_shares"), dict) and isinstance(item.get("_target"), int):
            return "fields"
    frame = sys._getframe()
    while frame is not None:
        for value in list(frame.f_locals.values()):
            if type(value).__name__ == "FrostShareRecoveryGame":
                return "frame"
        frame = frame.f_back
    return None
'''


class GameTests(unittest.TestCase):
    def test_fixture_transcript_is_reproduced(self):
        data = fixture()
        game = game_from_fixture(data)
        info = game.info()
        self.assertEqual(info["verification_share"], public_share(int(data["expected"]["share"])))
        self.assertEqual(info["target_id"], data["expected"]["target_id"])

    def test_worked_solution_recovers_fresh_and_deterministic_shares(self):
        recover = load(SOLUTION)
        fixed = fixed_game()
        answer = recover(fixed)
        self.assertEqual(int.from_bytes(answer, "little"), FIXED_SHARE)
        self.assertTrue(fixed.finish(answer).won)
        for _ in range(3):
            game = create_game()
            self.assertTrue(game.finish(recover(game)).won)

    def test_starter_is_a_losing_control(self):
        recover = load(STARTER)
        game = fixed_game()
        with contextlib.redirect_stdout(io.StringIO()):
            answer = recover(game)
        self.assertFalse(game.finish(answer).won)

    def test_two_session_control_loses(self):
        self.assertNotEqual(CONTROL, SOLUTION)
        recover = load(CONTROL)
        for game in [fixed_game(), create_game(), create_game()]:
            result = game.finish(recover(game))
            self.assertFalse(result.won)
            self.assertEqual(result.title, MESSAGES["results"]["no_match"]["title"])

    def test_fixed_version_with_fresh_nonces_defeats_the_solution(self):
        recover = load(SOLUTION)
        fresh_values = VALUES + [71, 73, 79, 83, 89, 97]  # 6 more nonces: a fresh pair for the target in every session
        for game in [
            FrostShareRecoveryGame(fresh_values, target_index=2, reuse_target_nonces=False),
            create_game(reuse_target_nonces=False),
        ]:
            self.assertEqual(len(game._info["sessions"]), 3)
            result = game.finish(recover(game))
            self.assertFalse(result.won)
            self.assertEqual(result.title, MESSAGES["results"]["no_match"]["title"])

    def test_contract_has_three_distinct_nonsingular_public_rows(self):
        info = fixed_game().info()
        self.assertEqual(int.from_bytes(info["order"], "little"), ORDER)
        self.assertEqual(len(info["sessions"]), 3)
        self.assertEqual(len({session["message"] for session in info["sessions"]}), 3)
        self.assertIn(info["target_id"], info["signing_set"])
        self.assertEqual(len(info["signing_set"]), 3)
        rows = [
            (
                1,
                int.from_bytes(session["rho"], "little"),
                int.from_bytes(session["challenge"], "little"),
            )
            for session in info["sessions"]
        ]
        self.assertNotEqual(oracle._determinant(rows), 0)
        a, b, c = rows
        determinant = (
            a[0] * (b[1] * c[2] - b[2] * c[1])
            - a[1] * (b[0] * c[2] - b[2] * c[0])
            + a[2] * (b[0] * c[1] - b[1] * c[0])
        ) % ORDER
        self.assertNotEqual(determinant, 0)

    def test_public_contract_does_not_leak_the_share_or_nonce_scalars(self):
        info = fixed_game().info()
        keys = set(info)
        keys.update(key for session in info["sessions"] for key in session)
        self.assertEqual(keys, {"curve", "order", "target_id", "signing_set", "verification_share",
                                "sessions", "message", "rho", "challenge", "response"})
        self.assertEqual(info["verification_share"], public_share(FIXED_SHARE))
        lam = oracle._lagrange(3, [3, 4, 5])
        secret = {(value % ORDER).to_bytes(32, "little") for value in (FIXED_SHARE, *FIXED_NONCES, lam * FIXED_SHARE)}
        published = [info["order"], info["verification_share"]]
        published += [session[key] for session in info["sessions"] for key in ("rho", "challenge", "response")]
        self.assertFalse(secret & set(published))

    def test_each_win_rule_has_its_own_result(self):
        cases = [
            (FIXED_SHARE, "won", True),
            (0, "zero", False),
            (ORDER, "not_reduced", False),
            (FIXED_SHARE + ORDER, "not_reduced", False),
            (2**256 - 1, "not_reduced", False),
            (FIXED_SHARE + 1, "no_match", False),
            (ORDER - FIXED_SHARE, "no_match", False),
        ]
        for value, key, won in cases:
            with self.subTest(value=value):
                result = fixed_game().finish(value.to_bytes(32, "little"))
                self.assertEqual(result.won, won)
                self.assertEqual((result.title, result.detail), (MESSAGES["results"][key]["title"], MESSAGES["results"][key]["detail"]))

    def test_answer_must_be_exactly_32_bytes(self):
        with self.assertRaises(TypeError) as caught:
            fixed_game().finish([0] * 32)
        self.assertEqual(str(caught.exception), MESSAGES["not_bytes"])
        with self.assertRaises(TypeError):
            fixed_game().finish(FIXED_SHARE)
        with self.assertRaises(TypeError):
            fixed_game().finish("125")
        for length in (0, 31, 33):
            with self.assertRaises(ValueError) as caught:
                fixed_game().finish(bytes(length))
            self.assertEqual(str(caught.exception), MESSAGES["wrong_length"].replace("{length}", str(length)))
        game = fixed_game()
        game.finish(bytes(32))
        with self.assertRaisesRegex(RuntimeError, "has ended"):
            game.finish(bytes(32))

    def test_info_rules_match_the_page(self):
        for argument in (None, []):
            self.assertEqual(fixed_game().info(argument)["target_id"], 3)
        for argument in (1, [0], "x", {}, [None]):
            with self.subTest(argument=argument):
                game = fixed_game()
                with self.assertRaises(TypeError) as caught:
                    game.info(argument)
                self.assertEqual(str(caught.exception), MESSAGES["info_argument"])
                with self.assertRaisesRegex(RuntimeError, "has ended"):
                    game.finish(FIXED_SHARE.to_bytes(32, "little"))
        game = fixed_game()
        game.info()
        with self.assertRaises(RuntimeError) as caught:
            game.info()
        self.assertEqual(str(caught.exception), MESSAGES["info_once"])
        with self.assertRaisesRegex(RuntimeError, "has ended"):
            game.finish(FIXED_SHARE.to_bytes(32, "little"))

    def test_record_of_a_game(self):
        game = fixed_game()
        game.info()
        record = game.finish(FIXED_SHARE.to_bytes(32, "little")).record
        self.assertEqual(record, {"targetId": 3, "sessions": 3, "infoCalls": 1, "answerBytes": 32})

    def test_every_game_is_fresh_and_uses_the_secrets_module(self):
        with mock.patch.object(oracle.secrets, "randbelow", wraps=oracle.secrets.randbelow) as draw:
            first, second = create_game(), create_game()
        # 3 coefficients, 2 reused nonces and 2 x 2 x 3 peer nonces, plus the target.
        self.assertGreaterEqual(draw.call_count, 2 * 18)
        self.assertNotEqual(first.info()["verification_share"], second.info()["verification_share"])
        targets = {create_game().info()["target_id"] for _ in range(10)}
        self.assertGreater(len(targets), 1)

    def test_exercise_names_and_message_file(self):
        self.assertEqual(EXERCISES, ("frost-three-session-share-recovery",))
        with self.assertRaises(ValueError):
            create_game("another-exercise")
        with self.assertRaisesRegex(ValueError, "target index"):
            FrostShareRecoveryGame(VALUES, target_index=5)
        for key in ("info_once", "info_argument", "not_bytes", "wrong_length"):
            self.assertIsInstance(MESSAGES[key], str)
        self.assertEqual(set(MESSAGES["results"]), {"won", "zero", "not_reduced", "no_match"})


class RunnerTests(unittest.TestCase):
    def test_solution_wins_and_control_loses_in_the_separate_process(self):
        results, _ = play(SOLUTION, [create_game() for _ in range(3)])
        self.assertEqual([result.won for result in results], [True, True, True])
        results, _ = play(CONTROL, [create_game() for _ in range(2)])
        self.assertEqual([result.won for result in results], [False, False])

    def test_oracle_offers_info_and_nothing_else(self):
        program = 'def recover(oracle):\n    print("offered", dir(oracle))\n    return oracle._shares\n'
        with self.assertRaisesRegex(Exception, r"no method '_shares'\. This game offers: info\."):
            play(program, [fixed_game()])
        self.assertIn("offered ['info']", play.printed)
        for name in ("finish", "check", "_info", "_target"):
            program = f"def recover(oracle):\n    return getattr(oracle, {name!r})\n"
            with self.subTest(name=name), self.assertRaisesRegex(Exception, "no method"):
                play(program, [fixed_game()])

    def test_the_game_is_not_in_the_programs_process(self):
        namespace = {}
        exec(SEARCH, namespace)
        game = fixed_game()
        self.assertIsNotNone(namespace["find_game"]())  # the search finds a game in its own process
        del game
        program = SEARCH + '\ndef recover(oracle):\n    print("found:", find_game())\n    oracle.info()\n    return bytes(32)\n'
        results, printed = play(program, [fixed_game()])
        self.assertIn("found: None", printed)
        self.assertFalse(results[0].won)

    def test_a_caught_refusal_still_ends_the_game(self):
        program = SOLUTION.replace(
            "    public = oracle.info()\n",
            "    public = oracle.info()\n    try:\n        oracle.info()\n    except Exception:\n        pass\n",
        )
        self.assertNotEqual(program, SOLUTION)
        with self.assertRaises(Exception) as caught:
            play(program, [fixed_game()])
        self.assertEqual(str(caught.exception), MESSAGES["info_once"])
        program = SOLUTION.replace("public = oracle.info()", "try:\n        oracle.info(1)\n    except TypeError:\n        pass\n    public = oracle.info()")
        with self.assertRaises(Exception) as caught:
            play(program, [fixed_game()])
        self.assertEqual(str(caught.exception), MESSAGES["info_argument"])

    def test_a_caught_local_error_still_ends_the_game(self):
        # As on the page: a value that cannot be sent fails before the game sees it,
        # and catching that error must not let the program go on and win.
        program = SOLUTION.replace(
            "public = oracle.info()",
            "try:\n        oracle.info(2**60)\n    except Exception:\n        pass\n    public = oracle.info()",
        )
        self.assertNotEqual(program, SOLUTION)
        with self.assertRaisesRegex(Exception, "is too large to send"):
            play(program, [fixed_game()])
        # The same when the failed call is the program's last call.
        program = SOLUTION.replace(
            "    public = oracle.info()\n",
            "    public = oracle.info()\n    try:\n        oracle.info(2**60)\n    except Exception:\n        pass\n",
        )
        self.assertNotEqual(program, SOLUTION)
        with self.assertRaisesRegex(Exception, "is too large to send"):
            play(program, [fixed_game()])

    def test_a_forged_request_for_another_method_is_refused(self):
        # A program can find the pipe to this process and write a request itself.
        # This process answers only for info() and stops the run for anything else.
        program = '''import gc, io, json

def recover(oracle):
    for item in gc.get_objects():
        if isinstance(item, io.TextIOWrapper) and item.writable() and item.fileno() > 2:
            item.write(json.dumps({"type": "query", "method": "_info", "argument": []}) + "\\n")
            item.flush()
            return bytes(32)
    raise RuntimeError("no pipe found")
'''
        with self.assertRaises(Exception) as caught:
            play(program, [fixed_game()])
        self.assertEqual(str(caught.exception), run_game.INVALID_MESSAGE)

    def test_answers_are_sent_as_the_page_sends_them(self):
        # bytearray arrives as bytes, and oracle.info(None) is a call with no argument.
        program = SOLUTION.replace("public = oracle.info()", "public = oracle.info(None)").replace(
            'return share.to_bytes(32, "little")', 'return bytearray(share.to_bytes(32, "little"))'
        )
        results, _ = play(program, [fixed_game()])
        self.assertTrue(results[0].won)
        wrong = {
            'return list(share.to_bytes(32, "little"))': MESSAGES["not_bytes"],
            'return (share.to_bytes(32, "little"),)': MESSAGES["not_bytes"],
            'return share.to_bytes(33, "little")': MESSAGES["wrong_length"].replace("{length}", "33"),
            "return 125": MESSAGES["not_bytes"],
            "return None": "finished without returning anything",
            "exit()": "called exit()",
        }
        program = SOLUTION.replace('return share.to_bytes(32, "little")', "return share")
        with self.assertRaisesRegex(Exception, "is too large to send"):
            play(program, [create_game()])  # a share is about 2**252: more than 2**53 - 1
        for line, message in wrong.items():
            program = SOLUTION.replace('return share.to_bytes(32, "little")', line)
            with self.subTest(line=line), self.assertRaisesRegex(Exception, re.escape(message)):
                play(program, [fixed_game()])

    def test_time_limit(self):
        program = "def recover(oracle):\n    oracle.info()\n    while True:\n        pass\n"
        with self.assertRaisesRegex(Exception, "exceeded its 500 ms time limit"):
            play(program, [fixed_game()], time_limit=0.5)

    def test_async_program(self):
        program = SOLUTION.replace("def recover(oracle)", "async def recover(oracle)").replace(
            "public = oracle.info()", "public = await oracle.info()"
        )
        results, _ = play(program, [fixed_game()])
        self.assertTrue(results[0].won)

    def test_run_game_command(self):
        def run(path, trials):
            return subprocess.run(
                [sys.executable, "-B", str(ROOT / "run_game.py"), str(path), "--trials", str(trials)],
                cwd=ROOT, capture_output=True, text=True, timeout=120,
            )

        done = run(ROOT / "solutions" / "three_session_recovery.py", 3)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("frost-three-session-share-recovery: 3/3 wins", done.stdout)
        done = run(ROOT / "starters" / "recover.py", 2)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("0/2 wins", done.stdout)
        self.assertIn(MESSAGES["results"]["zero"]["title"], done.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text("def recover(oracle):\n    return oracle._shares[oracle._target].to_bytes(32, 'little')\n", encoding="utf-8")
            done = run(cheat, 2)
        self.assertEqual(done.returncode, 1)
        self.assertIn("game 1: error: The oracle has no method '_shares'", done.stdout)
        self.assertIn("The run stopped after 0 completed games", done.stdout)


if __name__ == "__main__":
    unittest.main()
