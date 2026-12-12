# Blind Relay Challenge kit

This dependency-free Python 3.11+ kit mirrors the browser’s equalized,
colluded, unique-size and sparse-timing operator-log games.

```bash
python run_game.py solutions/join_logs.py --mode equalized --trials 100
python run_game.py solutions/join_logs.py --mode joined --trials 100
python run_game.py solutions/join_logs.py --mode size --trials 100
python run_game.py solutions/join_logs.py --mode timing --trials 100
python -m unittest discover -s tests
```

Write `def adversary(oracle) -> int:`. Call `oracle.view(None)` exactly once and
return the randomized candidate index `0` or `1` that sent the row labelled
`sensitive`. The view contains only the operator-log fields named by its mode.

The equalized non-colluding mode has exact success 1/2. The direct join and
intentionally unique-size modes have exact success 1. The sparse-timing mode is
exact for this toy schedule only; it is not a deployment deanonymization rate.
The browser uses real fresh HPKE exchanges to obtain its ciphertext sizes. This
take-home kit independently mirrors the resulting public size profile and game
semantics without reimplementing HPKE.

The helpers `hex`, `bytes`, `xor`, `blocks`, `concat`, `equal`, and
`complement` are in scope (`bytes` is Python’s built-in constructor). The kit
never writes keys, hidden candidates, randomness or secret-bearing results to
links or persistent storage.

