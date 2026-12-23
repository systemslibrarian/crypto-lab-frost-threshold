# FROST Threshold Challenge: the Python kit

This kit is the page's Challenge on your own computer: the same game, the same
rules and the same messages. It needs Python 3.10 or newer and nothing else.

## Start here

```sh
python3 run_game.py starters/recover.py
python3 run_game.py solutions/three_session_recovery.py --trials 20
python3 -m unittest discover -s tests
```

Write your program in a copy of `starters/recover.py`. The worked solution in
`solutions/` gives the attack away, so try it yourself first.

## The game

FROST lets a group of signers make one Schnorr signature together. In every
signing session each signer sends a signature share

    z = d + rho * e + c * lambda * x   (mod L)

Here `x` is the signer's secret signing share, `(d, e)` is its secret nonce pair
(hiding nonce and binding nonce), `rho` is its binding factor, `c` is the
challenge, `lambda` is its Lagrange coefficient and `L` is the order of the
Ed25519 group. RFC 9591 says that a signer must use a new nonce pair in every
session.

Every game makes a fresh 3-of-5 group with a trusted dealer, picks a target
signer and lets it sign three different messages with two other signers. The
target uses **the same nonce pair in all three sessions**; the other two signers
use a new pair every time. Your program must find the target's signing share `x`.

## What your program gets

Write `def recover(oracle) -> bytes:`. The oracle has one method:

`oracle.info()` returns a dict. You may call it **once** per game, with no argument.

| key | value |
| --- | --- |
| `curve` | `"Ed25519"` |
| `order` | `L`, the group order, as 32 bytes |
| `target_id` | the number of the target signer (1 to 5) |
| `signing_set` | the three signers of every session, for example `[2, 3, 4]` |
| `verification_share` | the target's public key share, `x` times the Ed25519 base point (32 bytes) |
| `sessions` | a list of three dicts with `message` (bytes), `rho`, `challenge` and `response` (each 32 bytes) |

Every number is 32 bytes, little-endian: `int.from_bytes(b, "little")`.
`response` is the target's signature share `z`.

## How to win

Return `x` as exactly 32 bytes, little-endian: `x.to_bytes(32, "little")`.
You win a game when your number is from 1 to `L - 1` and your number times the
Ed25519 base point equals `verification_share`. The game never compares with a
hidden value. If you lose, the result says which rule failed: the number 0, a
number of `L` or more, or a number with the wrong public point.

A program that guesses wins with probability `1/L`, about `2**-252`: practically
never. The worked solution wins every game.

## Rules, as on the page

- Your program runs in a separate Python process. `oracle` has the method
  `info` and nothing else; the game, the shares and the nonces stay in
  `run_game.py`'s own process.
- A second call to `info()`, an argument to `info()` other than `None`, a wrong return type, a
  wrong length, an exception or more than 4 seconds in one game stops the whole
  run. It is never counted as a loss or a win, even when your program catches
  the error.
- The helpers of the page are in scope: `hex`, `xor`, `blocks`, `concat`,
  `equal`, `complement`, `fill`. Note that `hex(text)` turns hex text into
  bytes, as on the page; for a number, write `f"{x:x}"`.
- `print()` works; what your program prints appears in the terminal.

## What is in the kit

- `oracle.py`: the game, written again with the Python standard library only.
  Its Edwards-curve arithmetic is for this classroom game only: it is not
  constant-time and not for real keys.
- `run_game.py`: runs your program against fresh games and counts the wins.
- `starters/recover.py`: the page's starter. It reads the numbers and returns 0.
- `solutions/three_session_recovery.py`: the worked solution.
- `fixtures/recovery.json`: one fixed game that the page's tests and the kit's
  tests both reproduce. `fixtures/messages.json`: every message of the game,
  shared by the page and the kit.
- `labkit/helpers.py`: the page's helper functions.
- `tests/`: the kit's tests.
