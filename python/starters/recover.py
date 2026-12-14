def recover(oracle) -> bytes:
    public = oracle.info()
    sessions = public["sessions"]

    # TODO: solve the three public response equations for the target share.
    # Scalars are 32-byte little-endian values modulo public["order"].
    _ = sessions
    return bytes(32)
