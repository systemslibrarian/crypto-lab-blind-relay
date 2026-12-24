#!/usr/bin/env python3
"""Run your observer against fresh Blind Relay games on your own computer and count the wins.

    python3 run_game.py starters/adversary.py --mode equalized
    python3 run_game.py solutions/join_logs.py --mode timing --trials 200

The modes are the four constructions on the page: equalized, joined, size and
timing. As on the page, your program runs in its own Python process. It receives
an oracle with the method view and nothing else, it may use 4 seconds for each
game, and the first error ends the whole run.
"""

import argparse
import asyncio
import inspect
import math
import sys
from pathlib import Path

from labkit import helpers
from labkit.game import MODES, GameError
from labkit.separate_process import GameStopped, Runner, child_main
from oracle import create_game

SAFE_INT = 2**53 - 1
METHODS = ("view",)
TIME_LIMIT = 4.0  # seconds in one game, as on the page; the kit does not count the time inside the oracle
ANSWER_MESSAGE = "adversary(oracle) must return the number 0 or 1."
NOTHING_MESSAGE = (
    "adversary(oracle) finished without returning anything. End it with return 0 or return 1. "
    "Check that every path through your code reaches a return."
)
PENDING_MESSAGE = "Await every oracle.view call before returning your result."


def load_program(path):
    """Load a program into this process. The kit's own tests do this; main() does not."""
    return load_source(Path(path).read_text(encoding="utf-8"), path)


def load_source(source, path):
    """Compile the program once. Every game then runs it again from a fresh start."""
    code = compile(source, str(path), "exec")

    def instantiate():
        namespace = {"__name__": "__student__"}
        namespace.update({name: getattr(helpers, name) for name in helpers.__all__})
        exec(code, namespace)
        adversary = namespace.get("adversary")
        if not callable(adversary):
            raise SystemExit(f"{path}: define def adversary(oracle) -> int:")
        return adversary

    return instantiate


def as_sent(value, depth=0):
    """Copy a value the way the page sends it: plain Python types and nothing else."""
    if depth > 8:
        raise GameError("Your value is nested too deeply (more than 8 levels).")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        return str.__str__(value)
    if isinstance(value, int):
        number = int.__int__(value)
        if abs(number) > SAFE_INT:
            raise GameError(f"The number {number} is too large to send; send bytes instead.")
        return number
    if isinstance(value, float):
        number = float.__float__(value)
        if not math.isfinite(number):
            raise GameError("Numbers sent to the lab must be finite.")
        return number
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(memoryview(bytes(value)))
    if isinstance(value, (list, tuple)):
        return [as_sent(item, depth + 1) for item in list(value)]
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in dict.keys(value)):
            raise GameError("Dictionary keys must be plain strings.")
        return {str.__str__(key): as_sent(item, depth + 1) for key, item in dict.items(value)}
    if inspect.iscoroutine(value):
        value.close()
        raise GameError("You passed or returned a coroutine. In an async program, write await before every oracle call.")
    raise GameError(f"The lab cannot send a value of type {type(value).__name__}. Use None, int, str, list or dict.")


def open_oracle(game, awaited=False):
    """Return the oracle your program receives, the list of errors it causes, and its unfinished calls.

    The oracle has the method view and nothing else. Its arguments travel as on
    the page: no argument is an empty list, one argument is itself, several
    arguments are one list. The first broken rule ends the game, even when your
    program catches the error.
    """
    errors = []
    pending = set()

    def call(name, arguments):
        if not errors:
            try:
                argument = arguments[0] if len(arguments) == 1 else list(arguments)
                return as_sent(getattr(game, name)(as_sent(argument)))
            except Exception as error:
                errors.append(error if isinstance(error, GameError) else GameError(str(error)))
        raise errors[0]

    def call_later(name, arguments):
        async def complete():
            try:
                return call(name, arguments)
            finally:
                pending.discard(awaitable)

        awaitable = complete()
        pending.add(awaitable)
        return awaitable

    offered = call_later if awaited else call

    class Oracle:
        __slots__ = ()

        def view(self, *arguments):
            """view(None) -> dict with the records of this construction. One call per game."""
            return offered("view", arguments)

        def __getattr__(self, name):
            raise AttributeError(f"The oracle has no method {name!r}. This game offers: {', '.join(METHODS)}.")

        def __setattr__(self, name, value):
            raise AttributeError("The oracle is read-only.")

        def __dir__(self):
            return list(METHODS)

        def __repr__(self):
            return f"<oracle: {', '.join(METHODS)}>"

    return Oracle(), errors, pending


def answer_as_sent(answer):
    """Turn the program's answer into the value that the page would score."""
    if answer is None:
        raise GameError(NOTHING_MESSAGE)
    if answer is True or answer is False:
        return int(answer)
    if isinstance(answer, int) and int.__int__(answer) in (0, 1):
        return int.__int__(answer)
    raise GameError(ANSWER_MESSAGE)


def answer_of(adversary, game):
    """Run the program once against this game and return the answer the page would score."""
    oracle, errors, pending = open_oracle(game, awaited=inspect.iscoroutinefunction(adversary))
    try:
        answer = adversary(oracle)
        if inspect.iscoroutine(answer):  # a program that starts with "async def"
            answer = asyncio.run(answer)
    except SystemExit:
        raise GameError("Your program called exit(). Return 0 or 1 instead.") from None
    finally:
        for awaitable in tuple(pending):
            awaitable.close()
    if errors:
        raise errors[0]
    if pending:
        raise GameError(PENDING_MESSAGE)
    return answer_as_sent(answer)


def judge(game, guess):
    """End the game and return (won, hidden candidate, guess)."""
    won = game.finish(guess)
    return won, game.bit, guess


def play(adversary, mode="equalized", game=None):
    """Play one game in this process. For the kit's own tests."""
    game = game if game is not None else create_game(mode)
    return judge(game, answer_of(adversary, game))


def open_runner(source, path="<your program>", time_limit=TIME_LIMIT):
    """Start the separate process that runs this program. The games stay here."""
    return Runner(__file__, source, path, time_limit, lambda game: list(METHODS), as_sent, judge)


def wilson(successes, trials):
    """The 95% Wilson interval for the true success rate, as on the page."""
    z = 1.959963984540054
    rate = successes / trials
    scale = 1 + z * z / trials
    center = (rate + z * z / (2 * trials)) / scale
    radius = z * math.sqrt(rate * (1 - rate) / trials + z * z / (4 * trials * trials)) / scale
    return max(0.0, center - radius), min(1.0, center + radius)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("program", help="Python file defining adversary(oracle)")
    parser.add_argument("--mode", choices=MODES, default="equalized", help="which construction to play (default equalized)")
    parser.add_argument("--trials", type=int, default=100, help="how many fresh games to play (default 100)")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):  # a message with an unusual character must not stop the run
        sys.stdout.reconfigure(errors="backslashreplace")
    if not 1 <= args.trials <= 10_000:
        raise SystemExit("--trials must be between 1 and 10000")
    source = Path(args.program).read_text(encoding="utf-8")
    wins, number = 0, 1
    try:
        with open_runner(source, args.program) as runner:
            for number in range(1, args.trials + 1):
                won, bit, guess = runner.play(create_game(args.mode))
                wins += int(won)
                if args.trials <= 20:
                    print(f"game {number}: {'win ' if won else 'loss'} (you returned {guess}; the sensitive request came from candidate {bit})")
    except GameStopped as stop:
        print(f"game {number}: error: {stop.text}")
        if stop.line:
            print(f"This happened in line {stop.line} of your program ({stop.kind}).")
        print(f"The run stopped after {number - 1} completed games ({wins} wins).")
        print("As on the page, an error ends the whole run and gives no success rate. Fix the program and run again.")
        return 1
    low, high = wilson(wins, args.trials)
    rate = wins / args.trials
    print(f"{args.mode}: {wins}/{args.trials} correct guesses; success {rate:.4f}; advantage {2 * rate - 1:+.4f}")
    print(f"Wilson 95% success interval {low:.4f} to {high:.4f}; advantage interval {2 * low - 1:+.4f} to {2 * high - 1:+.4f}")
    print("Each game drew a new hidden candidate, candidate order, start time and timing order. A sample is not a proof.")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--child"]:
        child_main(load_source, answer_of)
    else:
        sys.exit(main())
