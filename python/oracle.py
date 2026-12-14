"""Independent standard-library oracle for the FROST Threshold Challenge.

This mirrors the browser contract and the Ed25519/FROST scalar equations. It is
small teaching code, not a constant-time or production cryptography library.
"""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Iterable, Iterator

P = 2**255 - 19
ORDER = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, P) % P
BASE_X = 15112221349535400772501151409588531511454012693041857206046113283949847762202
BASE_Y = 46316835694926478169428394003475163141307993866256225615783033603165251855960
BASE = (BASE_X, BASE_Y, 1, BASE_X * BASE_Y % P)
SESSION_COUNT = 3
THRESHOLD = 3
PARTICIPANTS = 5
Point = tuple[int, int, int, int]


def _point_add(left: Point, right: Point) -> Point:
    x1, y1, z1, t1 = left
    x2, y2, z2, t2 = right
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = 2 * D * t1 * t2 % P
    d = 2 * z1 * z2 % P
    e = (b - a) % P
    f = (d - c) % P
    g = (d + c) % P
    h = (b + a) % P
    return e * f % P, g * h % P, f * g % P, e * h % P


def _point_double(point: Point) -> Point:
    x, y, z, _t = point
    a = x * x % P
    b = y * y % P
    c = 2 * z * z % P
    d = -a % P
    e = ((x + y) * (x + y) - a - b) % P
    g = (d + b) % P
    f = (g - c) % P
    h = (d - b) % P
    return e * f % P, g * h % P, f * g % P, e * h % P


def scalar_multiply(scalar: int, point: Point = BASE) -> Point:
    scalar %= ORDER
    result: Point = (0, 1, 1, 0)
    addend = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_double(addend)
        scalar >>= 1
    return result


def encode_point(point: Point) -> bytes:
    x, y, z, _t = point
    inverse_z = pow(z, P - 2, P)
    affine_x = x * inverse_z % P
    affine_y = y * inverse_z % P
    encoded = bytearray(affine_y.to_bytes(32, "little"))
    encoded[31] |= (affine_x & 1) << 7
    return bytes(encoded)


def public_share(scalar: int) -> bytes:
    if not 0 < scalar < ORDER:
        raise ValueError("share must be a canonical Ed25519 scalar")
    return encode_point(scalar_multiply(scalar))


def _scalar_bytes(value: int) -> bytes:
    return (value % ORDER).to_bytes(32, "little")


def _lagrange(identifier: int, signing_set: list[int]) -> int:
    numerator = 1
    denominator = 1
    for other in signing_set:
        if other == identifier:
            continue
        numerator = numerator * (-other) % ORDER
        denominator = denominator * (identifier - other) % ORDER
    return numerator * pow(denominator, -1, ORDER) % ORDER


def _determinant(rows: list[tuple[int, int, int]]) -> int:
    a, b, c = rows
    return (
        a[0] * (b[1] * c[2] - b[2] * c[1])
        - a[1] * (b[0] * c[2] - b[2] * c[0])
        + a[2] * (b[0] * c[1] - b[1] * c[0])
    ) % ORDER


def _sha512(*parts: bytes) -> bytes:
    digest = hashlib.sha512()
    for part in parts:
        digest.update(part)
    return digest.digest()


def _binding_factor(
    identifier: int,
    public_key: bytes,
    message: bytes,
    commitments: list[tuple[int, bytes, bytes]],
) -> int:
    context = b"FROST-ED25519-SHA512-v1"
    encoded = b"".join(
        signer.to_bytes(32, "little") + hiding + binding
        for signer, hiding, binding in commitments
    )
    transcript = (
        public_key
        + _sha512(context, b"msg", message)
        + _sha512(context, b"com", encoded)
        + identifier.to_bytes(32, "little")
    )
    return int.from_bytes(_sha512(context, b"rho", transcript), "little") % ORDER


class Oracle:
    """One private game. Construct a new Oracle for every independent trial."""

    def __init__(
        self,
        scalars: Iterable[int] | None = None,
        target_index: int | None = None,
    ) -> None:
        self._scalars: Iterator[int] | None = iter(scalars) if scalars is not None else None
        coefficients = [self._next_scalar() for _ in range(THRESHOLD)]
        self._shares = {
            identifier: sum(
                coefficient * pow(identifier, degree, ORDER)
                for degree, coefficient in enumerate(coefficients)
            )
            % ORDER
            for identifier in range(1, PARTICIPANTS + 1)
        }
        self._group_public_key = public_share(coefficients[0])
        if target_index is None:
            target_index = secrets.randbelow(PARTICIPANTS)
        if not 0 <= target_index < PARTICIPANTS:
            raise ValueError("target index is outside the participant set")
        self._target = target_index + 1
        self._signing_set = sorted(
            {
                self._target,
                (target_index + 1) % PARTICIPANTS + 1,
                (target_index + 2) % PARTICIPANTS + 1,
            }
        )
        reused = self._next_scalar(), self._next_scalar()
        messages = [
            f"FROST share-recovery challenge session {index}".encode()
            for index in range(1, SESSION_COUNT + 1)
        ]
        for _attempt in range(32):
            sessions = [self._session(message, reused) for message in messages]
            rows = [
                (1, session["_rho"], session["_challenge"])
                for session in sessions
            ]
            if _determinant(rows):
                break
        else:
            raise RuntimeError("could not sample a non-singular three-session transcript")

        self._info = {
            "curve": "Ed25519",
            "order": ORDER.to_bytes(32, "little"),
            "target_id": self._target,
            "signing_set": list(self._signing_set),
            "verification_share": public_share(self._shares[self._target]),
            "sessions": [
                {
                    "message": session["message"],
                    "rho": _scalar_bytes(session["_rho"]),
                    "challenge": _scalar_bytes(session["_challenge"]),
                    "response": _scalar_bytes(session["_response"]),
                }
                for session in sessions
            ],
        }
        self._info_used = False

    def _next_scalar(self) -> int:
        value = (
            next(self._scalars)
            if self._scalars is not None
            else secrets.randbelow(ORDER - 1) + 1
        )
        if not isinstance(value, int) or not 0 < value < ORDER:
            raise ValueError("entropy returned a non-canonical scalar")
        return value

    def _session(self, message: bytes, reused: tuple[int, int]):
        nonces = {
            identifier: reused
            if identifier == self._target
            else (self._next_scalar(), self._next_scalar())
            for identifier in self._signing_set
        }
        commitments = [
            (
                identifier,
                encode_point(scalar_multiply(nonces[identifier][0])),
                encode_point(scalar_multiply(nonces[identifier][1])),
            )
            for identifier in self._signing_set
        ]
        rhos = {
            identifier: _binding_factor(
                identifier, self._group_public_key, message, commitments
            )
            for identifier in self._signing_set
        }
        group_commitment: Point = (0, 1, 1, 0)
        for identifier in self._signing_set:
            hiding, binding = nonces[identifier]
            group_commitment = _point_add(
                group_commitment,
                _point_add(
                    scalar_multiply(hiding),
                    scalar_multiply(rhos[identifier] * binding),
                ),
            )
        challenge = int.from_bytes(
            _sha512(encode_point(group_commitment), self._group_public_key, message),
            "little",
        ) % ORDER
        hiding, binding = reused
        response = (
            hiding
            + rhos[self._target] * binding
            + challenge
            * _lagrange(self._target, self._signing_set)
            * self._shares[self._target]
        ) % ORDER
        return {
            "message": message,
            "_rho": rhos[self._target],
            "_challenge": challenge,
            "_response": response,
        }

    def info(self):
        if self._info_used:
            raise RuntimeError("This game publishes info exactly once.")
        self._info_used = True
        return {
            **self._info,
            "signing_set": list(self._info["signing_set"]),
            "sessions": [dict(session) for session in self._info["sessions"]],
        }

    def check(self, answer: bytes) -> bool:
        if not isinstance(answer, bytes) or len(answer) != 32:
            raise TypeError("recover must return exactly 32 bytes")
        candidate = int.from_bytes(answer, "little")
        return (
            0 < candidate < ORDER
            and public_share(candidate) == self._info["verification_share"]
        )


class FrostRecoveryOracle(Oracle):
    """Fixture-backed compatibility wrapper used by the downloadable tests."""

    def __init__(self, fixture: dict) -> None:
        scalars = [int(value) for value in fixture["entropy_scalars"]]
        super().__init__(scalars, int(fixture["target_index"]))
        expected = fixture["expected"]
        observed = {
            "target_id": self._info["target_id"],
            "signing_set": self._info["signing_set"],
            "share": str(self._shares[self._target]),
            "verification_share": self._info["verification_share"].hex(),
            "sessions": [
                {
                    "rho": session["rho"].hex(),
                    "challenge": session["challenge"].hex(),
                    "response": session["response"].hex(),
                }
                for session in self._info["sessions"]
            ],
        }
        if observed != expected:
            raise ValueError("fixture does not match the FROST transcript contract")

    def judge(self, answer: bytes) -> tuple[bool, dict[str, int]]:
        return self.check(answer), {"sessions": SESSION_COUNT, "answer_bytes": len(answer)}
