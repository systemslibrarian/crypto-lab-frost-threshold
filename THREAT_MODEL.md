# frost-threshold Threat Model

## Security Goals
- Demonstrate real threshold signing with FROST over Ed25519.
- Show that any valid subset of size `t` can produce a verifiable standard signature.
- Prevent accidental disclosure of nonces in UI rendering.

## What This Demo Proves
- The key is split and signing is share-based.
- Signature shares alone are not full signatures.
- Aggregated output verifies as standard Ed25519 signature bytes (cross-checked in tests against the independent `ed25519-dalek` verifier).
- Different valid subsets can produce different but valid signatures.
- The normal RFC 9591 signing and aggregation path does not reconstruct the group private key; aggregation consumes only public verifying shares. This statement excludes trusted-dealer setup, this single browser page holding at least `t` shares, and the deliberate nonce-pair-reuse exhibit that recovers the exact group secret. Adaptive security is a separate property and is not proved by this demo.

## What This Demo Does Not Prove
- Production readiness under hostile endpoint compromise.
- Network transport security between independent signer devices.
- Hardware-backed key isolation.
- Byzantine coordinator hardening beyond protocol-level checks.

## Trusted Dealer Limitation
This demo uses trusted dealer key generation (`generate_with_dealer`).
- Dealer sees full secret material during setup.
- Malicious dealer can bias or exfiltrate shares.

How DKG addresses this:
- Distributed key generation removes single trusted dealer.
- Participants jointly produce shares without a single party learning full signing key.

## Nonce Reuse Catastrophe
Complete nonce-pair reuse in the live Schnorr/FROST experiment leaks long-term key material.
- Reusing a signer's complete hiding/binding nonce pair across the demonstrated sessions reveals share secrets. Partial-component reuse and multi-message presignature capacity are separate analyses not implemented here.
- Demo mitigations:
  - Fresh nonces generated each Round 1 call with CSPRNG (`getrandom`/Web Crypto)
  - Nonces stored in-memory only
  - Nonces never displayed by UI
  - Nonces zeroized after Round 2 signing in Rust

## Browser Security Boundaries
Assumptions:
- Browser runtime and JS engine are not actively compromised.
- No malicious extension is reading memory/DOM state.

Risks:
- XSS could exfiltrate in-memory shares/nonces.
- Devtools and memory snapshots can expose secret state.
- Side-channel concerns are outside demo scope.

## Data Handling
- Secrets are kept in memory only; no localStorage/sessionStorage persistence.
- Secret bytes are zeroized in the Rust bridge after use.
- Caveat: for pedagogical transparency, the WASM API returns each secret signing share to JavaScript (where it is shown under a "Show secret share scalar" disclosure). Those JS-resident copies live in the page's heap for the session and are not zeroizable from Rust. A production signer would never export secret shares to the UI layer.

## Coordinator and Aggregator Risks
- Coordinator can deny service by withholding/biasing package assembly.
- Misreporting and liveness are not fully addressed by this educational UI.

## Why This Is a Demo
This project is intentionally educational and transparent.
- It prioritizes conceptual clarity and protocol traceability.
- It is not a hardened distributed signer service.

Production systems require:
- DKG and robust key ceremony
- authenticated channels and anti-replay controls
- audit logging and secure enclaves/HSMs
- key lifecycle and incident response controls

## Adaptive-security scope

Signature-equation checks, aggregation controls and nonce-use experiments do not prove adaptive security of this browser implementation. The visible research section distinguishes static/adaptive corruption, public verifying shares, erasure assumptions and parameter-specific LDVR regimes. Its theorem notation uses signing threshold `T=t+1`; the UI’s signing threshold is `T`, even where controls label it `t`. The September 2026 papers remain preprints. All shares are visible to one page, so these roles are not isolated endpoints.
