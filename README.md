# crypto-lab-frost-threshold

## What It Is
This demo implements FROST RFC 9591 threshold signing over Ed25519 with Schnorr-style signature shares, using Rust compiled to WASM in the browser. It walks through trusted-dealer key generation, Round 1 nonce commitments, Round 2 signature shares, and final aggregation into a standard Ed25519 signature. During normal signing and aggregation, a threshold of shareholders produces a signature without reconstructing the group private key. The trusted dealer used in this lab handles the full secret during setup. A threshold of cooperating shareholders could reconstruct it outside the signing protocol. Beside that signer-set-private FROST result, Exhibit 7 implements [Boneh–Shoup accountable threshold BLS](https://toc.cryptobook.us/book.pdf): a proof-of-possession-registered signer bitmap and one BLS12-381 aggregate signature let the verifier recover and check the exact signing-key set. The final Challenge lets students write Python that recovers one signing share from three sessions in which that signer repeats its complete nonce pair. This is an asymmetric threshold-signature security model.

## When to Use It
This demo is educational (see the threat model below), but conceptually FROST fits when:
- One account or service key should require multi-party approval — threshold signing removes single-custodian control.
- A team needs distributed key custody — any t-of-n subset produces one normal, verifier-facing Ed25519 signature.
- Signer availability must survive partial outages — signatures still work if enough participants are online.
- It is a poor fit when one signer must act instantly without coordination, since FROST signing is interactive across rounds.
- Do NOT use this implementation in production — it is an educational WASM demo, not an audited threshold-signing library.

## Live Demo
**[systemslibrarian.github.io/crypto-lab-frost-threshold](https://systemslibrarian.github.io/crypto-lab-frost-threshold/)**

You can set participant count n and threshold t, generate shares, run Round 1 and Round 2, and aggregate the signature for verification. The interface also includes message input and a simulate-failure control to demonstrate invalid aggregation when insufficient shares are provided.

Exhibit 7 sends the same quorum through an accountable BLS construction, then lets you edit its signer bitmap, try three absent-signer framing strategies, corrupt a share, attempt a rogue cancellation key, and run the trusted-dealer framing fixture in which every cryptographic check remains green.

The numbered exhibits are:

1. **Key Generation** — trusted-dealer FROST shares and the Shamir polynomial.
2. **Participant Selection** — choose any quorum of at least the threshold size.
3. **Round 1** — hiding and binding nonce commitments.
4. **Round 2** — one signature share from each selected participant.
5. **Aggregation & Verification** — one standard Ed25519 signature.
6. **Any Subset Works** — distinct quorum runs, one invariant group key.
7. **Who signed? Private versus accountable** — private FROST beside proof-of-possession-registered BLS ATS, including its framing and trusted-dealer limits.
8. **Nonce attack and binding consistency** — complete nonce-pair reuse leaks the group key; replacing only R breaks verification.
9. **Challenge** — write `recover(oracle) -> bytes` in Python: solve the three signature-share equations of a signer that reused its nonce pair, and return its signing share as 32 little-endian bytes.

Several steps now include diagrams of the mechanism, not just hex: an interactive Shamir finite-field value trace in Key Generation (toggle *t−1 shares* → 97 candidate polynomials and secrets remain, vs *t shares* → one polynomial and f(0) lock in; connecting lines are only a visual guide between discrete F_97 evaluations); a hiding-vs-binding two-cell explainer in Round 1; an aggregation flow that shows the signature shares — each already carrying the live Lagrange coefficient its signer applied in Round 2, recomputed from the actual signer set — being *added* into one signature, with secret shares routed to a locked box that never feeds the aggregator, plus an in-page check that re-sums the shares mod the group order and compares the result against the `s` half of the signature the aggregator returned; and an "any subset" comparison that puts the *invariant group public key* side by side under two different signatures so you can see it is byte-for-byte identical.

## What Can Go Wrong

The "Nonce attack and binding consistency" section contains a live nonce-reuse attack and a separate binding-equation experiment on a small 2-of-3 group. Both use actual `@noble/curves` Ed25519 verification; that verifies the signature equation rather than every internal protocol or security property.

- **Complete Round-1 nonce-pair reuse across signing attempts.** *Live:* reuse each signer's complete hiding/binding nonce pair across three sessions and the exhibit solves a 3×3 linear system per signer, recovers the exact group secret, forges an arbitrary message, and the real Ed25519 verifier accepts it. With a fresh pair per session (the control) the forgery is rejected. Reusing only one component, or amortizing presignatures across messages, is a different analysis. ePrint 2026/563 shows that the natural k-for-k message-capacity generalization is insecure even for k = 2, and proves a (k+1)-for-k construction secure in the generic group and random oracle models; this lab implements neither construction.
- **Binding-term consistency.** The separate TypeScript experiment signs with the RFC 9591 binding transcript, retains the exact honest response sum `z`, and replaces only the group commitment `R` with an unweighted commitment sum. The original signature verifies and the mismatched equation fails. A separate, consistently defined `ρ = 1` honest-signing control still verifies. This is **not a concurrent Drijvers/ROS forgery demonstration**, and honest acceptance does not establish that unbound protocol's security. Published Appendix E.1 tests check the binding inputs, factors, response shares and final signature; Ed25519 acceptance alone does not prove transcript conformance. The main Rust/WASM signing path remains separate.
- **Trusted-dealer key generation is a single point of trust.** This demo uses a trusted dealer; a real deployment usually wants a distributed key generation so no one party ever sees the full key.
- **A signer bitmap identifies keys, not necessarily their human holders.** The accountable BLS fixture verifies and traces `{2, 4, 5}`, yet the trusted dealer can produce those shares itself because it generated and retained every α_i. The panel therefore reports `VERIFIED AND TRACED — AND FRAMED BY THE DEALER` rather than treating tracing as proof of human participation.
- **Same-message BLS aggregation needs a rogue-key defence.** The accountable construction uses the proof-of-possession ciphersuite from [`draft-irtf-cfrg-bls-signature-07` §§3.3 and 4.2.3](https://datatracker.ietf.org/doc/draft-irtf-cfrg-bls-signature/07/) and rejects any key whose `PopVerify` fails. Its deliberately broken no-PoP control shows a cancellation key making the raw aggregate pairing pass while naming honest keys. The BLS signature scheme source is an IRTF Internet-Draft, not an RFC; [RFC 9380](https://www.rfc-editor.org/rfc/rfc9380) specifies only hash-to-curve.
- **Wrong threshold or insufficient shares.** Supplying fewer than t shares cannot produce a valid signature; mismatched participant sets or indices yield aggregation that fails verification.
- **Weak randomness for nonces.** Predictable Round 1 nonces undermine the whole scheme, since Schnorr security rests on unique, unpredictable nonces.

## Real-World Usage
- [**RFC 9591**](https://www.rfc-editor.org/rfc/rfc9591.html#section-1) is the CFRG’s informational specification for two-round threshold Schnorr signing. It leaves distributed key generation out of scope and describes trusted-dealer setup in Appendix C.
- **Cryptocurrency custody and wallets** use threshold Schnorr so that spending requires a t-of-n quorum rather than one exposed private key.
- **Bitcoin Taproot / BIP-340 Schnorr** makes FROST-style threshold signatures attractive because the aggregate output is an ordinary on-chain Schnorr signature with no special script.
- **Reference implementations** such as the Zcash Foundation's `frost` crates provide audited libraries that production systems build on.
- **Distributed code/release signing** can require multiple maintainers to jointly produce one verifier-facing signature without a shared key file.

## How to Run Locally
```bash
git clone https://github.com/systemslibrarian/crypto-lab-frost-threshold
cd crypto-lab-frost-threshold
npm install
npm run dev
```

No environment variables are required for local development.

## What It Teaches
The demo walks the protocol end to end and proves five things with live values you generate yourself:
- **Signing and aggregation use shares.** Key generation splits one Ed25519 key with Verifiable Secret Sharing. Normal FROST signing and aggregation do not reconstruct the group private key. A quorum with enough shares can reconstruct it.

  **What this page does not demonstrate is isolation, and it cannot.** `frost_keygen` is a trusted dealer running in your browser, and it returns every participant's secret share to the one page you are reading — see `KeygenOutput.shares` in `crate/src/keygen.rs`, where each share carries its `secret` as hex. That page therefore holds enough material to reconstruct the key at any moment, whatever the protocol says, and the only reason it does not is that it chooses not to. A real deployment has each share generated and held somewhere the others cannot reach, which is the point of distributed key generation (see Limitations).

  So the signature is real and the roles are real; the boundaries between participants are drawn, not enforced. The cross-verification against `ed25519-dalek` establishes that the signature is correct, and tests nothing about isolation.
- **Any set of at least *t* signers can participate, with no special roles.** RFC 9591 permits a signing set of any size from *t* through *n*; the workbench accepts both threshold-sized and larger quorums.
- **A share is not a signature.** Round 2 yields 32-byte partial shares that are useless alone; only aggregation produces a real signature. Two 32-byte shares are *summed into one 32-byte scalar s* (not concatenated); the final 64-byte signature is the pair (R, s).
- **The signature uses the ordinary Ed25519 encoding and verifier.** Its 64 bytes contain no participant list. The signature alone therefore does not identify the signing subset. Coordination transcripts or application logs may reveal who took part. [RFC 9591 §6.1](https://www.rfc-editor.org/rfc/rfc9591.html#section-6.1). (The test suite cross-verifies it with the independent `ed25519-dalek` library.)
- **Signature encoding and accountability are different properties.** FROST produces one 64-byte signature whose bytes contain no signer-set field and use the ordinary Ed25519 verifier interface. That does not prove page, coordinator, transport, transcript, or formal full-session privacy. The adjacent Boneh–Shoup §22.2.6 construction produces `(J, σ)`: a signer bitmap plus one 48-byte BLS12-381 G1 aggregate, verified against exactly the proof-of-possession-registered G2 keys named by `J`. That makes the signing-key set traceable, at the cost of bitmap bytes, but the trusted-dealer fixture proves it does not establish which human holders participated. The primitive gate pins one drand quicknet round as a **private, non-accountable** BLS known answer (one vector from drand's published API); no published ATS known-answer vector is claimed.

A progress tracker, per-step "why it matters" callouts, in-step diagrams (Shamir polynomial plot, hiding-vs-binding cells, Lagrange aggregation flow, invariant-key comparison), and a closing recap reinforce each idea.

## Challenge and Python kit

The browser Challenge uses the shared Crypto Lab Worker runner, release `2026.12.10.1`, with self-hosted Pyodide `314.0.8`.

- **What the program receives.** `oracle.info()`, once per game and with no argument, returns the group order `order`, `target_id`, `signing_set`, the target's `verification_share` and three `sessions`, each with `message`, `rho`, `challenge` and `response` (the target's signature share z). Every number is 32 bytes, little-endian.
- **The game.** Every game makes a fresh 3-of-5 group with a trusted dealer, a fresh target signer and a fresh nonce pair (d, e), and runs three signing sessions with three different messages through the lab's own `frostSign`. The target uses the same nonce pair in all three sessions, so z = d + rho·e + c·λ·x gives three linear equations in d, e and λ·x. All secrets come from `crypto.getRandomValues`.
- **What it must return.** The target's signing share x as exactly 32 little-endian bytes.
- **How a game is won.** x is from 1 to L − 1 and x times the Ed25519 base point equals the public verification share. The game never compares with a hidden value. A loss says which rule failed (zero, not reduced modulo L, wrong public point). A second `info()` call, an argument, a wrong type or length, an exception or more than 4 seconds ends the run as an error, never as a win.
- **Predicted results.** The worked solution wins 10 of 10 games. The starter (returns 0) and the control (plain Schnorr nonce-reuse algebra on two sessions, which ignores the binding nonce) win 0. A program that guesses wins with probability 1/L, about 2^-252. In the fixed version that RFC 9591 requires, a new nonce pair in every session, the same solution recovers nothing; the unit and kit tests check this.

The downloadable `python/` kit plays the same game with only the standard library (Python 3.10 or newer): `oracle.py`, `run_game.py` (your program runs in a separate Python process and gets `info()` and nothing else, with the page's rules and 4-second limit), the starter, the worked solution, a fixed game that both test suites reproduce (`fixtures/recovery.json`), the game's messages shared with the page (`fixtures/messages.json`), and tests. From the kit directory:

```sh
python3 run_game.py starters/recover.py
python3 run_game.py solutions/three_session_recovery.py --trials 10
python3 -m unittest discover -s tests
```

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Key Generation.** Adi Shamir, “How to Share a Secret,” Communications of the ACM, vol. 22, no. 11, 1979, pp. 612–613. [doi:10.1145/359168.359176](https://doi.org/10.1145/359168.359176). Key Generation: The construction section gives the polynomial sharing rule and the threshold reconstruction condition illustrated by the key-generation plot.
- **Key Generation, Round 1, Round 2, Aggregation & Verification, Nonce attack and binding consistency, Challenge.** D. Connolly, C. Komlo, I. Goldberg, and C. A. Wood, “The Flexible Round-Optimized Schnorr Threshold (FROST) Protocol for Two-Round Schnorr Signatures,” RFC 9591, 2024. [doi:10.17487/RFC9591](https://doi.org/10.17487/RFC9591). Key Generation: The ciphersuite and key-generation sections define the FROST group and trusted-dealer interface used by the live signer. Round 1: The ciphersuite and signing sections specify the hiding and binding nonce commitments and the transcript-dependent binding factor. Round 2: Sections 5 and 6 define the Lagrange-weighted signature-share equation and the coordinator checks. Aggregation & Verification: Section 6 gives aggregation and verification, including the ordinary group public key and final Schnorr signature. Nonce attack and binding consistency: Section 7 requires one-time nonce pairs; the exhibit shows the linear equations exposed when that requirement is violated. Challenge: Sections 5–7 identify the response equation and the nonce-secrecy condition used by the three-session recovery game.
- **Round 1, Challenge.** Chelsea Komlo and Ian Goldberg, “FROST: Flexible Round-Optimized Schnorr Threshold Signatures,” IACR Cryptology ePrint Archive, Report 2020/852, 2020. [Official source (no DOI)](https://eprint.iacr.org/2020/852). Round 1: The protocol description explains why the first round commits to two nonce points before signature shares are produced. Challenge: The original protocol description supplies the two-nonce signing structure whose complete reuse creates three solvable equations.
- **Round 2.** C. P. Schnorr, “Efficient Signature Generation by Smart Cards,” Journal of Cryptology, vol. 4, no. 3, 1991, pp. 161–174. [doi:10.1007/BF00196725](https://doi.org/10.1007/BF00196725). Round 2: The identification and signature equations supply the Schnorr relation that the threshold responses jointly satisfy.
- **Who signed? Private versus accountable.** Thomas Ristenpart and Scott Yilek, “The Power of Proofs-of-Possession: Securing Multiparty Signatures against Rogue-Key Attacks,” Advances in Cryptology – EUROCRYPT 2007, 2007, pp. 228–245. [doi:10.1007/978-3-540-72540-4_13](https://doi.org/10.1007/978-3-540-72540-4_13). Who signed? Private versus accountable: Rogue-key attacks on multiparty signatures, and proofs of possession as the defence, in which each signer proves it knows the secret key behind the public key it registers. The exhibit’s no-PoP control builds such a cancellation key, and its PopVerify registration step rejects it.
- **Nonce attack and binding consistency, Challenge.** Jonas Nick, Tim Ruffing, Yannick Seurin, and Pieter Wuille, “MuSig-DN: Schnorr Multi-Signatures with Verifiably Deterministic Nonces,” Proceedings of the 2020 ACM SIGSAC Conference on Computer and Communications Security (CCS), 2020, pp. 1717–1731. [doi:10.1145/3372297.3417236](https://doi.org/10.1145/3372297.3417236). Nonce attack and binding consistency: Why a signer in a multi-party Schnorr protocol must never sign twice with one nonce: an attacker who obtains two different partial signatures under the same nonce learns the signer’s secret key, and the deterministic nonces of single-signer schemes (RFC 6979) do not prevent this. Challenge: The same algebra with FROST’s hiding and binding nonce pair needs three sessions instead of two.
- **Nonce attack and binding consistency.** Manu Drijvers, Kasra Edalatnejad, Bryan Ford, Eike Kiltz, Julian Loss, Gregory Neven, and Igors Stepanovs, “On the Security of Two-Round Multi-Signatures,” 2019 IEEE Symposium on Security and Privacy, 2019, pp. 1084–1101. [doi:10.1109/sp.2019.00050](https://doi.org/10.1109/sp.2019.00050). Nonce attack and binding consistency: Shows that the two-round Schnorr multi-signatures without pairings (BCJ, MWLD, CoSi and two-round MuSig) cannot be proved secure with known techniques, points out flaws in the published proofs of those that had one, and gives practical sub-exponential attacks on all of them. The binding panel names this concurrent attack but does not run it.
- **Nonce attack and binding consistency.** Philipp Jovanovic, Ben Riva, and Arnab Roy, “Optimizing FROST for Message Capacity,” IACR Cryptology ePrint Archive, Report 2026/563, 2026. [Official source (no DOI)](https://eprint.iacr.org/2026/563). Nonce attack and binding consistency: The paper shows the natural k-for-k capacity generalization is insecure even for k = 2 and proves a (k+1)-for-k construction secure in the generic group and random oracle models; it is context, not the nonce-reuse attack run here.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Shamir vs FROST](https://systemslibrarian.github.io/crypto-lab-shamir-vs-frost/)
- [GG20 Wallet](https://systemslibrarian.github.io/crypto-lab-gg20-wallet/)
- [VSS Gate](https://systemslibrarian.github.io/crypto-lab-vss-gate/)
- [Shamir Gate](https://systemslibrarian.github.io/crypto-lab-shamir-gate/)
- [Ed25519 Forge](https://systemslibrarian.github.io/crypto-lab-ed25519-forge/)
- [Threshold ML-DSA](https://systemslibrarian.github.io/crypto-lab-threshold-mldsa/)

<!-- END GENERATED RELATED DEMOS -->

### How the related labs connect to this one

- [crypto-lab-gg20-wallet](https://systemslibrarian.github.io/crypto-lab-gg20-wallet/) — threshold ECDSA, the harder secp256k1 cousin of threshold Schnorr.
- [crypto-lab-threshold-mldsa](https://systemslibrarian.github.io/crypto-lab-threshold-mldsa/) — distributed post-quantum signing with threshold ML-DSA.
- [crypto-lab-vss-gate](https://systemslibrarian.github.io/crypto-lab-vss-gate/) — Feldman/Pedersen verifiable secret sharing, the keygen layer under FROST.
- [crypto-lab-shamir-gate](https://systemslibrarian.github.io/crypto-lab-shamir-gate/) — Shamir secret sharing and Lagrange interpolation fundamentals.
- [crypto-lab-ed25519-forge](https://systemslibrarian.github.io/crypto-lab-ed25519-forge/) — the single-party Ed25519 signature FROST aggregates into.
- [crypto-lab-pulse-chain](https://systemslibrarian.github.io/crypto-lab-pulse-chain/) — private threshold BLS whose quorums produce one byte-identical group signature with no signer bitmap.
- [crypto-lab-musig-gate](https://systemslibrarian.github.io/crypto-lab-musig-gate/) — multisignature indistinguishability and the need to retain signer records elsewhere.
- [crypto-lab-pairing-gate](https://systemslibrarian.github.io/crypto-lab-pairing-gate/) — pairing equations, rogue keys, and proof-of-possession registration.
- [crypto-lab-shamir-vs-frost](https://systemslibrarian.github.io/crypto-lab-shamir-vs-frost/) — reconstructing a shared secret versus producing a threshold signature without reconstructing it.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Publishing and build requirements

Use Node24 and run `npm ci`, `cargo test --manifest-path crate/Cargo.toml`, and `npm run wasm` before TypeScript checks or the site build. The generated `pkg` module is a prerequisite; a missing module is not a failing protocol test. Tailwind4 styling requires Safari16.4+, Chrome111+ or Firefox128+.

For the Challenge rollout, the verified local totals are 39 Vitest tests, 2 publication-control tests, 8 Python-kit tests, 10 Rust tests, and 25 production-browser tests. The 14 Challenge mutations and the pre-existing 8 accountable-threshold mutations were all killed and restored. The current initial HTML + entry JavaScript + CSS is 319,650 bytes raw / 100,705 bytes at gzip level 9, an increase of 103,673 raw / 30,353 gzip bytes from the recorded pre-Challenge baseline. The lazy runtime chunk plus self-hosted Pyodide assets total 13,437,874 raw / 6,308,554 gzip bytes and are not requested until first Run; the separately requested Python-kit ZIP is 21,563 bytes. These are measured build artifacts, not claims of zero overhead.

After the Challenge review, `npm test` runs 44 Vitest tests, the 2 publication-control tests and the 27 Python-kit tests; the browser suite has 29 tests, and all 26 Challenge mutations (`npm run test:challenge-mutations`) are killed. The byte sizes above are from the rollout and were not measured again.

`npm run deploy` requests the existing gated `deploy.yml` workflow for remote `main`; it does not upload local files. A queued request is not proof of deployment. Confirm the workflow and public site separately. The main Rust/WASM implementation is unchanged by the exhibit and CSS repairs; this build does not establish reproducibility of a previously distributed WASM binary.

## Adaptive-corruption research context

The live demo includes an **Adaptive corruption** section with dated primary sources, the `T=t+1` notation conversion, baseline and large-roster examples, and explicit proof/attack/executable-demo boundaries. A valid signature or failed single-share forgery is not an adaptive-security proof. See [the 2025 proof](https://eprint.iacr.org/2025/1061), [the September 2026 attack preprint](https://eprint.iacr.org/2026/2126), [the contextualization preprint](https://eprint.iacr.org/2026/2203), and [Bacho's October 2026 follow-up](https://eprint.iacr.org/2026/2554) (approved 20 October; preprint). The follow-up reports a concrete LDVR attack with 488 signers and 173 corruptions for canonical Curve25519 evaluation points. Separately, it measures a successful subset search with 228 signers and 114 corruptions when evaluation points are adversarially chosen. The latter measurement is not an end-to-end compromise of this browser demo. This addition does not change the signing engine or nonce/binding controls.

### Accountable quorum correction

Accountable signing now uses the current complete participant selection before falling
back to the last FROST quorum. The private card continues to show the quorum that produced
its recorded signature. Changing signers therefore retires the ATS result and the next
ATS signature follows the new selection. The POP signature and proof domains, required
PopVerify registration, and quicknet BASIC-suite contrast are preserved. The deployment
gate also replays the mutation ledger with structured owning-test assertion checks.
