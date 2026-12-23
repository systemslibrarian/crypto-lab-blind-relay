# Blind Relay Challenge kit

This kit plays the same four games as the Challenge on the page, on your own
computer. It needs Python 3.10 or newer and nothing else.

## Start here

```bash
python3 run_game.py starters/adversary.py --mode equalized --trials 1
python3 run_game.py solutions/join_logs.py --mode timing --trials 100
python3 -m unittest discover -s tests
```

`--mode` chooses the construction: `equalized`, `joined`, `size` or `timing`.
`--trials` is the number of fresh games (1 to 10,000; default 100). With 20
games or fewer, the kit prints the result of every game.

## The game

In every game, two clients each send one request through an Oblivious HTTP
relay and gateway. One request is sensitive (the search "chest pain
symptoms") and one is routine (the search "tea"). A hidden bit chooses which
of the two candidates sent the sensitive request.

Write `def adversary(oracle) -> int:`. Call `view = oracle.view(None)` once per
game. Then return `0` or `1`: the index of the candidate that sent the
sensitive request. You win the game when that index is right.

`view` is a dictionary:

- `mode` and `projection`: the name of the construction.
- `candidates`: two rows with `index` (0 or 1) and `client_ip`.
- `relay_view`: the relay's records, one row per client, with `client_ip`,
  `size` (ciphertext bytes) and `at_ms` (arrival time in milliseconds).
- `gateway_view`: the gateway's records, one row per request, with `request`
  (`"sensitive"` or `"routine"`), `size` and `at_ms`.
- `joined_view`: an empty list, except in the `joined` construction, where each
  row has `client_ip` and `request`.

## The four constructions

- `equalized`: padding makes both ciphertexts the same size, both requests
  arrive at the same time, and the relay and the gateway keep their records
  apart.
- `joined`: the relay and the gateway work together (they collude) and join
  their records.
- `size`: no padding, so each ciphertext is as long as its request needs. Both
  requests arrive at the same time.
- `timing`: padding makes the sizes equal, but the two requests are sent
  20 ms apart, and either one may go first. Each request reaches the gateway
  2 ms after it reaches the relay.

Before you run, predict the success rate for each construction. The solution
in `solutions/join_logs.py` explains its steps; read it after you have tried.

## Rules

- One call to `oracle.view(None)` per game. A second call, another argument, a
  return value other than 0 or 1 (`True` and `False` count as 1 and 0), no
  return value, an error or `exit()` stops the whole run with an error, even
  when your program catches the error. It never counts as a win.
- Each game starts your program again from the beginning.
- The page also stops a game after 4 seconds. The kit has no time limit.
- A program that starts with `async def adversary(oracle)` writes
  `view = await oracle.view(None)`.

The helpers `hex`, `xor`, `blocks`, `concat`, `equal`, `complement` and `fill`
are in scope, as on the page. This game does not need them.

## What is in the kit

- `run_game.py`: plays fresh games and prints the success rate with a 95%
  interval, as on the page.
- `oracle.py` and `labkit/game.py`: the game. The page makes real HPKE
  ciphertexts to get its sizes. The kit does not rebuild HPKE: it uses the
  sizes that the page measures (311 bytes with padding; 112 and 96 bytes
  without).
- `starters/adversary.py`: the starting program from the page.
- `solutions/join_logs.py`: the worked solution from the page.
- `fixtures/vectors.json`: fixed games that the page's tests and the kit's
  tests both check.
- `tests/test_kit.py`: the kit's own tests.

Your program receives an oracle with the method `view` and nothing else. The
kit runs your program in the same Python process as the game, so a program
that reads the kit's own memory could find the hidden bit; that is not the
attack, and the page does not allow it. The page keeps the game outside your
program. The kit writes no files.
