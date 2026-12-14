def _inverse(value: int, modulus: int) -> int:
    return pow(value % modulus, -1, modulus)


def _solve(rows: list[list[int]], values: list[int], modulus: int) -> list[int]:
    matrix = [
        [entry % modulus for entry in row] + [value % modulus]
        for row, value in zip(rows, values, strict=True)
    ]
    for column in range(3):
        pivot = next(index for index in range(column, 3) if matrix[index][column])
        matrix[column], matrix[pivot] = matrix[pivot], matrix[column]
        scale = _inverse(matrix[column][column], modulus)
        matrix[column] = [(entry * scale) % modulus for entry in matrix[column]]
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
        rows.append([1, rho, challenge])
        values.append(response)

    _hiding_nonce, _binding_nonce, weighted_share = _solve(rows, values, modulus)
    coefficient = _lagrange_at_zero(
        public["target_id"], list(public["signing_set"]), modulus
    )
    share = weighted_share * _inverse(coefficient, modulus) % modulus
    return share.to_bytes(32, "little")
