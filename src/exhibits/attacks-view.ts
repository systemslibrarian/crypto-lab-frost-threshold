import { escapeHtml, insight } from '../ui/display';
import type { NonceReuseResult, BindingResult } from './attacks';

const short = (hex: string): string => `${hex.slice(0, 12)}…${hex.slice(-12)}`;

const renderNonceReuse = (r: NonceReuseResult | null): string => {
  if (!r) {
    return '<p class="muted">Not run yet.</p>';
  }
  const rows = `
    <ul class="attack-rows">
      <li><span>Real group secret x</span><span class="mono">${short(r.secretHex)}</span></li>
      <li><span>Recovered x</span><span class="mono">${r.recoveredSecretHex ? short(r.recoveredSecretHex) : '— (recovery failed)'}</span></li>
      <li><span>Forged message</span><span>${escapeHtml(r.forgedMessage)}</span></li>
    </ul>`;
  if (r.reuse && r.keyRecovered && r.forgeryAccepted) {
    return `${rows}
      <p class="error" role="status" data-verdict="leaked">
        ⚠ GROUP KEY RECOVERED — it equals the real key exactly. A forged signature on
        “${escapeHtml(r.forgedMessage)}” was <strong>ACCEPTED by the real Ed25519 verifier</strong>.
        Reusing the complete Round-1 hiding/binding nonce pair across signing sessions is catastrophic.
      </p>`;
  }
  return `${rows}
    <p class="verified" role="status" data-verdict="safe">
      ✓ A fresh hiding/binding nonce pair each session: the 3×3 system yields the wrong key and the forged
      signature is <strong>REJECTED</strong> by the real Ed25519 verifier. This is why
      complete Round-1 nonce pair must never be reused.
    </p>`;
};

const renderBinding = (r: BindingResult | null): string => {
  if (!r) {
    return '<p class="muted">Not run yet.</p>';
  }
  return `
    <ul class="attack-rows">
      <li><span>Correct FROST aggregate (binding folded into R)</span>
        <span class="${r.boundVerified ? 'verified' : 'error'}" data-verdict="bound">${r.boundVerified ? 'ACCEPTED ✓' : 'rejected'}</span></li>
      <li><span>Only R replaced; original honest response z retained</span>
        <span class="${r.unboundVerified ? 'error' : 'verified'}" data-verdict="unbound">${r.unboundVerified ? 'accepted' : 'REJECTED ✓'}</span></li>
      <li><span>Consistent ρ<sub>i</sub> = 1 honest-signing control</span>
        <span class="${r.honestUnboundVerified ? 'verified' : 'error'}" data-verdict="honest-unbound">${r.honestUnboundVerified ? 'ACCEPTED ✓' : 'rejected'}</span></li>
      <li><span>Original R | z</span><span class="mono">${short(r.boundSignatureHex.slice(0, 64))} | ${short(r.boundSignatureHex.slice(64))}</span></li>
      <li><span>Altered R | same z</span><span class="mono">${short(r.alteredSignatureHex.slice(0, 64))} | ${short(r.alteredSignatureHex.slice(64))}</span></li>
    </ul>
    <p class="${!r.unboundVerified && r.boundVerified ? 'verified' : 'error'}" role="status">
      The binding transcript includes the group public key, separately hashed message and
      ordered commitments, then the participant identifier (RFC 9591 §§4.4 and 6.1).
      Replacing only R makes it inconsistent with the unchanged response z, so verification fails.
      Consistent unbound honest signing can still verify. This experiment does not mount a
      concurrent Drijvers/ROS forgery or establish security for that unbound protocol.
    </p>`;
};

/**
 * A nonce-reuse attack and a separate equation-consistency experiment.
 * Actual Ed25519 verification is distinct from protocol-transcript conformance.
 */
export const renderAttacksExhibit = (
  nonceReuse: NonceReuseResult | null,
  binding: BindingResult | null,
  nonceBusy: boolean,
  bindingBusy: boolean,
): string => `
  <section class="exhibit attacks" id="attacks">
    <h2><span class="step-badge" aria-hidden="true">⚔</span> Nonce attack and binding consistency</h2>
    <p>
      These separate TypeScript experiments use a small <strong>2-of-3 group</strong> built in your
      browser. The binding transcript has RFC 9591 known-answer tests, and verdicts come from
      an Ed25519 verifier. The main signing walkthrough uses the separate Rust/WASM FROST path.
    </p>

    <div class="attack-panel">
      <h3>1 · Complete Round-1 nonce-pair reuse across signing attempts</h3>
      <p>
        Reuse the same complete hiding/binding nonce pair across three signing sessions and each signer's secret drops out
        of a 3×3 linear system; summed over the signing set that is the whole group key. Then a forged
        message is signed with it and handed to the real verifier.
      </p>
      ${insight('This executable attack reuses the <em>complete hiding/binding nonce pair</em>. RFC 9591 §5.1 defines that pair and forbids reusing it across invocations of <span class="mono">sign</span>; §7.3 describes key recovery. Reusing only one component, or amortizing presignatures across several messages, is a different analysis. ePrint 2026/563 shows that the natural k-for-k message-capacity generalization is insecure even for k = 2, and proves a (k+1)-for-k message-capacity construction secure in the generic group and random oracle models. This lab implements neither construction.')}
      <div class="attack-actions">
        <button id="attack-nonce-reuse" ${nonceBusy ? 'disabled' : ''}>Reuse nonces &rarr; recover key &rarr; forge</button>
        <button id="attack-nonce-control" class="secondary" ${nonceBusy ? 'disabled' : ''}>Control: fresh nonces (safe)</button>
      </div>
      <div id="attack-nonce-output" class="attack-output">${renderNonceReuse(nonceReuse)}</div>
    </div>

    <div class="attack-panel">
      <h3>2 · Binding-term consistency check</h3>
      <p>
        Sign once with the RFC binding transcript, preserve the exact response sum z, then replace
        only the group commitment R with the unweighted sum. The real Ed25519 verifier accepts
        the original signature and rejects the mismatched one. A separate honest control uses
        ρ = 1 consistently in both commitments and responses; it is not an attack-security claim.
      </p>
      <div class="attack-actions">
        <button id="attack-binding" ${bindingBusy ? 'disabled' : ''}>Run binding consistency controls</button>
      </div>
      <div id="attack-binding-output" class="attack-output">${renderBinding(binding)}</div>
    </div>
  </section>
`;
