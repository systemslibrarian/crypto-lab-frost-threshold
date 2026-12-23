# In every session the target signer i sent the signature share
#     z = d + rho * e + c * (lambda_i * x_i)   (mod L).
# The nonce pair (d, e) is the same in all three sessions, so the three shares
# are three linear equations in the same three unknowns: d, e and w = lambda_i * x_i.
# rho and c differ from session to session, so the equations are independent
# (the game makes sure of this).


def _inverse(value: int, modulus: int) -> int:
    # L is prime, so every number that is not 0 modulo L has an inverse.
    return pow(value % modulus, -1, modulus)


def _solve(rows: list[list[int]], values: list[int], modulus: int) -> list[int]:
    """Solve rows * (d, e, w) = values modulo L by Gaussian elimination."""
    matrix = [
        [entry % modulus for entry in row] + [value % modulus]
        for row, value in zip(rows, values, strict=True)
    ]
    for column in range(3):
        # Find a row with a nonzero entry in this column and move it up.
        pivot = next(index for index in range(column, 3) if matrix[index][column])
        matrix[column], matrix[pivot] = matrix[pivot], matrix[column]
        # Scale it so that the entry becomes 1 ...
        scale = _inverse(matrix[column][column], modulus)
        matrix[column] = [(entry * scale) % modulus for entry in matrix[column]]
        # ... and subtract it from every other row, so that their entry becomes 0.
        for row in range(3):
            if row == column:
                continue
            factor = matrix[row][column]
            matrix[row] = [
                (left - factor * right) % modulus
                for left, right in zip(matrix[row], matrix[column], strict=True)
            ]
    return [matrix[index][3] for index in range(3)]


def _lagrange_at_zero(identifier: int, signing_set: list[int], modulus: int) -> int:
    # lambda_i = product over the other signers j of j / (j - i), modulo L.
    # It depends only on the public signing set.
    numerator = 1
    denominator = 1
    for other in signing_set:
        if other == identifier:
            continue
        numerator = numerator * (-other) % modulus
        denominator = denominator * (identifier - other) % modulus
    return numerator * _inverse(denominator, modulus) % modulus


def recover(oracle) -> bytes:
    public = oracle.info()
    modulus = int.from_bytes(public["order"], "little")
    rows = []
    values = []
    for session in public["sessions"]:
        rho = int.from_bytes(session["rho"], "little")
        challenge = int.from_bytes(session["challenge"], "little")
        response = int.from_bytes(session["response"], "little")
        rows.append([1, rho, challenge])  # coefficients of d, e and w
        values.append(response)

    # Step 1: three equations, three unknowns.
    _hiding_nonce, _binding_nonce, weighted_share = _solve(rows, values, modulus)
    # Step 2: w = lambda_i * x_i, so divide by lambda_i.
    coefficient = _lagrange_at_zero(
        public["target_id"], list(public["signing_set"]), modulus
    )
    share = weighted_share * _inverse(coefficient, modulus) % modulus
    # Step 3: return x_i as 32 little-endian bytes.
    return share.to_bytes(32, "little")
