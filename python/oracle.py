"""Public constructor and shared fixture adapter."""

from labkit.game import RelayGame, fixture_view


def create_game(mode="equalized", randbelow=None):
    """Create one fresh operator-log distinguishing game."""
    return RelayGame(mode) if randbelow is None else RelayGame(mode, randbelow)


__all__ = ["create_game", "fixture_view"]

