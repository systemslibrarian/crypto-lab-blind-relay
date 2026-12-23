"""Native mirror of the Blind Relay operator-log distinguishing games."""

import copy
import secrets

MODES = ("equalized", "joined", "size", "timing")
CLIENT_IPS = ("203.0.113.7", "203.0.113.21")
PADDED_SIZE = 311
SENSITIVE_SIZE = 112
ROUTINE_SIZE = 96


class GameError(Exception):
    """A fail-closed game contract violation."""


def build_view(mode, bit, candidate_swap, sensitive_size, routine_size, base_ms, routine_first=False):
    """Build the records that one construction gives the program.

    routine_first matters only in the sparse-timing construction: the routine
    request is then sent 20 ms before the sensitive one instead of 20 ms after.
    """
    if mode not in MODES:
        raise GameError("Unknown construction.")
    if bit not in (0, 1) or type(bit) is not int:
        raise GameError("The hidden candidate must be 0 or 1.")
    ips = list(reversed(CLIENT_IPS)) if candidate_swap else list(CLIENT_IPS)
    sensitive_ip = ips[bit]
    routine_ip = ips[1 - bit]
    timing = mode == "timing"
    sensitive_at = base_ms + (20 if timing and routine_first else 0)
    routine_at = base_ms + (20 if timing and not routine_first else 0)
    relay_view = sorted(
        (
            {"client_ip": sensitive_ip, "size": sensitive_size, "at_ms": sensitive_at},
            {"client_ip": routine_ip, "size": routine_size, "at_ms": routine_at},
        ),
        key=lambda row: row["client_ip"],
    )
    joined_view = []
    if mode == "joined":
        joined_view = [
            {"client_ip": routine_ip, "request": "routine"},
            {"client_ip": sensitive_ip, "request": "sensitive"},
        ]
    projection = {
        "equalized": "separate equal-size, equal-schedule logs",
        "joined": "joined operator records",
        "size": "separate logs with ciphertext sizes",
        "timing": "separate equal-size logs with a sparse simulated clock",
    }[mode]
    return {
        "mode": mode,
        "projection": projection,
        "candidates": [
            {"index": 0, "client_ip": ips[0]},
            {"index": 1, "client_ip": ips[1]},
        ],
        "relay_view": relay_view,
        "gateway_view": [
            {"request": "routine", "size": routine_size, "at_ms": routine_at + 2},
            {"request": "sensitive", "size": sensitive_size, "at_ms": sensitive_at + 2},
        ],
        "joined_view": joined_view,
    }


class RelayGame:
    """One fair-bit game with one immutable operator-log projection."""

    def __init__(self, mode="equalized", randbelow=None):
        if mode not in MODES:
            raise GameError("Unknown construction.")
        self.mode = mode
        self._randbelow = randbelow or secrets.randbelow
        self.bit = self._randbelow(2)
        swap = self._randbelow(2) == 1
        base_ms = self._randbelow(32)
        routine_first = self._randbelow(2) == 1
        if mode == "size":
            sensitive_size, routine_size = SENSITIVE_SIZE, ROUTINE_SIZE
        else:
            sensitive_size = routine_size = PADDED_SIZE
        self._view = build_view(mode, self.bit, swap, sensitive_size, routine_size, base_ms, routine_first)
        self._viewed = False
        self._closed = False
        self._failure = None

    def _fail(self, error):
        if self._failure is None:
            self._failure = error if isinstance(error, GameError) else GameError(str(error))
        raise self._failure

    def _check_open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError("This game is already closed.")

    def view(self, argument):
        """view(None) -> dict: the records of this construction. One call per game."""
        self._check_open()
        if argument is not None:
            self._fail(GameError("Call view(None)."))
        if self._viewed:
            self._fail(GameError("This game allows one view(None) call."))
        self._viewed = True
        return copy.deepcopy(self._view)

    def finish(self, answer):
        self._check_open()
        if type(answer) is not int or answer not in (0, 1):
            self._fail(GameError("adversary(oracle) must return the integer 0 or 1."))
        self._closed = True
        return answer == self.bit


def fixture_view(case):
    """Build one shared deterministic browser/Python fixture."""
    return build_view(
        case["mode"],
        case["bit"],
        case["candidate_swap"],
        case["sensitive_size"],
        case["routine_size"],
        case["base_ms"],
        case.get("routine_first", False),
    )

