import json
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game  # noqa: E402
from labkit.game import GameError, RelayGame, build_view, fixture_view  # noqa: E402
from solutions.join_logs import adversary as join_logs  # noqa: E402


class SeededBelow:
    def __init__(self, seed):
        self.random = random.Random(seed)

    def __call__(self, upper):
        return self.random.randrange(upper)


class Draws:
    """Fixed draws in the game's order: hidden bit, roster swap, start time, timing order."""

    def __init__(self, *values):
        self.values = list(values)

    def __call__(self, upper):
        value = self.values.pop(0)
        assert 0 <= value < upper
        return value


def play(mode, program, seed):
    game = RelayGame(mode, SeededBelow(seed))
    won, _, _ = run_game.play(program, mode, game)
    return won


def earliest_relay_row(oracle):
    """The control: guess from the relay's clock alone, without the gateway."""
    view = oracle.view(None)
    index = {row["client_ip"]: row["index"] for row in view["candidates"]}
    return index[min(view["relay_view"], key=lambda row: row["at_ms"])["client_ip"]]


def source(text):
    namespace = {}
    exec(text, namespace)
    return namespace["adversary"]


class KitTests(unittest.TestCase):
    def test_shared_browser_python_fixtures(self):
        cases = json.loads((ROOT / "fixtures" / "vectors.json").read_text(encoding="utf-8"))
        self.assertIn(True, [case.get("routine_first", False) for case in cases])
        for case in cases:
            self.assertEqual(fixture_view(case), case["view"], case["name"])

    def test_contract_types_budget_and_sticky_failure(self):
        game = RelayGame("equalized", SeededBelow("invalid"))
        with self.assertRaisesRegex(GameError, r"view\(None\)"):
            game.view(0)
        with self.assertRaisesRegex(GameError, r"view\(None\)"):
            game.finish(0)
        for answer in (True, False, -1, 2, "0", None):
            invalid = RelayGame("equalized", SeededBelow(repr(answer)))
            with self.assertRaisesRegex(GameError, "integer 0 or 1"):
                invalid.finish(answer)
        repeated = RelayGame("joined", SeededBelow("repeat"))
        repeated.view(None)
        with self.assertRaisesRegex(GameError, "one view"):
            repeated.view(None)
        closed = RelayGame("size", SeededBelow("closed"))
        closed.view(None)
        closed.finish(0)
        with self.assertRaisesRegex(GameError, "already closed"):
            closed.view(None)
        with self.assertRaisesRegex(GameError, "already closed"):
            closed.finish(0)

    def test_every_trial_has_fresh_state(self):
        states = set()
        for trial in range(50):
            game = RelayGame("timing", SeededBelow(f"fresh/{trial}"))
            view = game.view(None)
            sensitive, routine = (next(row for row in view["gateway_view"] if row["request"] == name) for name in ("sensitive", "routine"))
            states.add((game.bit, view["candidates"][0]["client_ip"], view["gateway_view"][0]["at_ms"], sensitive["at_ms"] < routine["at_ms"]))
        self.assertEqual({bit for bit, _, _, _ in states}, {0, 1})
        self.assertEqual({first for _, first, _, _ in states}, {"203.0.113.7", "203.0.113.21"})
        self.assertEqual({order for _, _, _, order in states}, {True, False})
        self.assertGreater(len(states), 20)

    def test_default_games_draw_with_the_secrets_module(self):
        draws = []

        def recording(upper):
            value = random.Random(len(draws)).randrange(upper)
            draws.append(upper)
            return value

        RelayGame("timing", recording)
        self.assertEqual(draws, [2, 2, 32, 2])
        import labkit.game as game_module

        self.assertIs(RelayGame("equalized")._randbelow, game_module.secrets.randbelow)

    def test_worked_program_matches_exact_and_chance_predictions(self):
        for mode in ("joined", "size", "timing"):
            for trial in range(100):
                self.assertTrue(play(mode, join_logs, f"{mode}/{trial}"))
        wins = sum(play("equalized", join_logs, f"equalized/{trial}") for trial in range(1000))
        self.assertGreater(wins, 450)
        self.assertLess(wins, 550)

    def test_timing_order_is_random_so_the_relay_clock_alone_does_not_win(self):
        # Draws: bit 0, no swap, start 3 ms, routine request first.
        routine_first = RelayGame("timing", Draws(0, 0, 3, 1))
        view = routine_first.view(None)
        self.assertEqual(view["relay_view"], [
            {"client_ip": "203.0.113.21", "size": 311, "at_ms": 3},
            {"client_ip": "203.0.113.7", "size": 311, "at_ms": 23},
        ])
        self.assertFalse(run_game.play(earliest_relay_row, "timing", RelayGame("timing", Draws(0, 0, 3, 1)))[0])
        self.assertTrue(run_game.play(earliest_relay_row, "timing", RelayGame("timing", Draws(0, 0, 3, 0)))[0])
        self.assertTrue(run_game.play(join_logs, "timing", RelayGame("timing", Draws(0, 0, 3, 1)))[0])
        # 1,000 fresh games: the control stays near 1/2 (a binomial bound of about 6 standard deviations).
        wins = sum(play("timing", earliest_relay_row, f"control/{trial}") for trial in range(1000))
        self.assertGreater(wins, 400)
        self.assertLess(wins, 600)

    def test_relay_records_alone_and_gateway_records_alone_hide_the_candidate(self):
        def seen(mode, bit, part):
            rows = []
            for swap in (False, True):
                for base_ms in range(32):
                    for routine_first in (False, True):
                        view = build_view(mode, bit, swap, 311, 311, base_ms, routine_first)
                        rows.append(json.dumps(part(view), sort_keys=True))
            return sorted(rows)

        relay = lambda view: [view["candidates"], view["relay_view"]]  # noqa: E731
        gateway = lambda view: [view["candidates"], view["gateway_view"]]  # noqa: E731
        for mode in ("equalized", "timing"):
            self.assertEqual(seen(mode, 0, relay), seen(mode, 1, relay), mode)
        for mode in ("equalized", "joined", "timing"):
            self.assertEqual(seen(mode, 0, gateway), seen(mode, 1, gateway), mode)

    def test_the_program_gets_view_and_nothing_else(self):
        game = RelayGame("equalized", SeededBelow("surface"))
        oracle, errors, _ = run_game.open_oracle(game)
        self.assertEqual(dir(oracle), ["view"])
        for name in ("bit", "_view", "finish", "_failure", "_randbelow", "__dict__"):
            with self.assertRaises(AttributeError, msg=name):
                getattr(oracle, name)
        for name in ("finish", "view", "bit"):
            with self.assertRaisesRegex(AttributeError, "read-only"):
                setattr(oracle, name, None)
        self.assertEqual(errors, [])
        for cheat in (
            "def adversary(oracle):\n    return oracle.bit\n",
            "def adversary(oracle):\n    oracle.finish = lambda answer: True\n    return 0\n",
            "def adversary(oracle):\n    return oracle._view['candidates'][0]['index']\n",
        ):
            with self.assertRaises((AttributeError, GameError), msg=cheat):
                run_game.play(source(cheat), "equalized", RelayGame("equalized", SeededBelow(cheat)))

    def test_a_caught_refusal_still_ends_the_game(self):
        programs = {
            "def adversary(oracle):\n    try:\n        oracle.view(1)\n    except Exception:\n        pass\n    return 0\n": r"view\(None\)",
            "def adversary(oracle):\n    oracle.view(None)\n    try:\n        oracle.view(None)\n    except Exception:\n        pass\n    return 0\n": "one view",
            "def adversary(oracle):\n    try:\n        oracle.view()\n    except Exception:\n        pass\n    return 0\n": r"view\(None\)",
            "def adversary(oracle):\n    try:\n        oracle.view(None, None)\n    except Exception:\n        pass\n    return 0\n": r"view\(None\)",
        }
        for program, message in programs.items():
            game = RelayGame("joined", SeededBelow(program))
            with self.assertRaisesRegex(GameError, message, msg=program):
                run_game.play(source(program), "joined", game)
            with self.assertRaises(GameError):
                game.finish(0)

    def test_answers_are_read_as_on_the_page(self):
        def answering(value):
            def adversary(oracle):
                oracle.view(None)
                return value

            return adversary

        class Zero(int):
            pass

        for value, guess in ((True, 1), (False, 0), (0, 0), (1, 1), (Zero(0), 0)):
            won, bit, seen = run_game.play(answering(value), "equalized", RelayGame("equalized", SeededBelow(repr(value))))
            self.assertEqual(seen, guess)
            self.assertIs(type(seen), int)
            self.assertEqual(won, bit == guess)
        for value in ("1", 1.0, 2, -1, 2**64, [1], {"guess": 1}):
            with self.assertRaisesRegex(GameError, "must return the number 0 or 1", msg=repr(value)):
                run_game.play(answering(value), "equalized", RelayGame("equalized", SeededBelow(repr(value))))
        with self.assertRaisesRegex(GameError, "without returning anything"):
            run_game.play(answering(None), "equalized")

    def test_async_programs_exit_and_forgotten_awaits(self):
        async def awaited(oracle):
            view = await oracle.view(None)
            return 0 if view["mode"] == "equalized" else 1

        won, bit, guess = run_game.play(awaited, "equalized", RelayGame("equalized", SeededBelow("async")))
        self.assertEqual((won, guess), (bit == 0, 0))

        async def forgot(oracle):
            oracle.view(None)
            return 0

        with self.assertRaisesRegex(GameError, "Await every oracle.view call"):
            run_game.play(forgot, "equalized")

        def leaves(oracle):
            oracle.view(None)
            raise SystemExit(0)

        with self.assertRaisesRegex(GameError, "exit"):
            run_game.play(leaves, "equalized")

    def test_run_game_command(self):
        def run(*arguments):
            return subprocess.run(
                [sys.executable, str(ROOT / "run_game.py"), *arguments],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=60,
            )

        solved = run("solutions/join_logs.py", "--mode", "timing", "--trials", "30")
        self.assertEqual(solved.returncode, 0, solved.stderr)
        self.assertIn("timing: 30/30 correct guesses", solved.stdout)
        started = run("starters/adversary.py", "--mode", "size", "--trials", "2")
        self.assertEqual(started.returncode, 0, started.stderr)
        self.assertIn("'request': 'sensitive'", started.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "read_the_bit.py"
            cheat.write_text("def adversary(oracle) -> int:\n    return oracle.bit\n", encoding="utf-8")
            refused = run(str(cheat), "--trials", "10")
        self.assertEqual(refused.returncode, 1)
        self.assertIn("The oracle has no method 'bit'", refused.stdout)
        self.assertNotIn("correct guesses", refused.stdout)


if __name__ == "__main__":
    unittest.main()
