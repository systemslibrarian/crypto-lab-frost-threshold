# FROST signing-share recovery kit

Implement `recover(oracle) -> bytes`. Call `oracle.info()` once, solve the three
response equations modulo the published Ed25519 order, remove the target’s
public Lagrange coefficient, and return the canonical 32-byte little-endian
share. The checker accepts only when that scalar’s Ed25519 public point equals
the published verification share.

Run the starter or worked solution from this directory:

```sh
python3 run_game.py starters/recover.py --trials 10
python3 run_game.py solutions/three_session_recovery.py --trials 10
python3 -m unittest discover -s tests
```

The oracle uses only Python’s standard library and mirrors the browser’s public
contract. Its Edwards arithmetic is educational and not constant-time.
