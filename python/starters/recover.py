def recover(oracle) -> bytes:
    # info() gives the public record of three signing sessions. You may call it once per game.
    info = oracle.info()
    L = int.from_bytes(info["order"], "little")  # the group order: all numbers are modulo L
    i = info["target_id"]  # the signer to attack
    print("target signer", i, "signing set", info["signing_set"])

    for session in info["sessions"]:
        # Every number is 32 bytes, little-endian.
        rho = int.from_bytes(session["rho"], "little")  # binding factor
        c = int.from_bytes(session["challenge"], "little")  # challenge
        z = int.from_bytes(session["response"], "little")  # signature share of signer i
        print(f"rho {rho:x}"[:14], f"c {c:x}"[:12], f"z {z:x}"[:12], "...")

    # In each session signer i sent  z = d + rho * e + c * lambda_i * x_i  (mod L),
    # with its nonce pair (d, e), its Lagrange coefficient lambda_i and its signing share x_i.
    # TODO: find x_i, the signing share of signer i.
    x_i = 0
    return x_i.to_bytes(32, "little")
