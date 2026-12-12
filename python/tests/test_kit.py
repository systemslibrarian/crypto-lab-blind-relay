import json
import random
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from labkit.game import GameError, RelayGame, fixture_view  # noqa: E402
from solutions.join_logs import adversary as join_logs  # noqa: E402


class SeededBelow:
    def __init__(self, seed):
        self.random = random.Random(seed)

    def __call__(self, upper):
        return self.random.randrange(upper)


def play(mode, program, seed):
    game = RelayGame(mode, SeededBelow(seed))
    return game.finish(program(game))


class KitTests(unittest.TestCase):
    def test_shared_browser_python_fixtures(self):
        cases = json.loads((ROOT / "fixtures" / "vectors.json").read_text(encoding="utf-8"))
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

    def test_every_trial_has_fresh_state(self):
        states = set()
        for trial in range(50):
            game = RelayGame("timing", SeededBelow(f"fresh/{trial}"))
            view = game.view(None)
            states.add((game.bit, tuple(row["client_ip"] for row in view["candidates"]), view["gateway_view"][0]["at_ms"]))
        self.assertEqual({bit for bit, _, _ in states}, {0, 1})
        self.assertGreater(len(states), 20)

    def test_worked_program_matches_exact_and_chance_predictions(self):
        for mode in ("joined", "size", "timing"):
            for trial in range(100):
                self.assertTrue(play(mode, join_logs, f"{mode}/{trial}"))
        wins = sum(play("equalized", join_logs, f"equalized/{trial}") for trial in range(1000))
        self.assertGreater(wins, 450)
        self.assertLess(wins, 550)


if __name__ == "__main__":
    unittest.main()

