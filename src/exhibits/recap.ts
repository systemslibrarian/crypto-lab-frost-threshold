import { escapeHtml } from '../ui/display';
import type { FrostSession } from '../ui/state';

/**
 * Closing summary. Reinforces the four claims the demo actually proves, and ties
 * each one to a live value the learner just produced (when available).
 */
export const renderRecap = (session: FrostSession): string => {
  const signed = session.finalSignature !== null && session.verified;
  const { threshold, numParticipants } = session.config;
  const signers = session.selectedParticipants.length || threshold;

  const liveNote = signed
    ? `<p class="recap-live">
         You just produced a valid <strong>${threshold}-of-${numParticipants}</strong> signature with
         <strong>${signers}</strong> signers. It is a standard 64-byte Ed25519 signature
         (<span class="mono">${escapeHtml(session.finalSignature ?? '')}</span>). The signing rounds and
         aggregator used shares. This browser also ran the dealer and holds every share.
       </p>`
    : `<p class="muted">Run the full flow above to produce a live signature, then come back here.</p>`;

  const takeaways = [
    [
      'Signing and aggregation use shares',
      'The RFC 9591 signing and aggregation steps do not reconstruct the group private key. In this lesson a trusted dealer generates the key and gives all shares to one page. A quorum holding enough shares can reconstruct the secret. Keeping those shares on separate devices is a deployment responsibility.'
    ],
    [
      'Any set of at least t signers can participate — no special roles',
      'Any participating set from <em>t</em> through <em>n</em> can sign. Which eligible participants take part is irrelevant; there are no designated or privileged signers.'
    ],
    [
      'A share is not a signature',
      'Round 2 produces partial signature shares (32-byte scalars). Alone they are useless; only aggregation yields a real signature.'
    ],
    [
      'The output uses the standard Ed25519 signature format',
      'Aggregation yields a 64-byte signature checked by an Ed25519 verifier with the group public key and message. The signature has no signer list. Application records or signing transcripts can still identify participants.'
    ]
  ]
    .map(
      ([title, body]) => `
      <li>
        <strong>${title}</strong>
        <span>${body}</span>
      </li>`
    )
    .join('');

  return `
    <section class="exhibit recap">
      <h2><span class="step-badge" aria-hidden="true">★</span> What You Just Proved</h2>
      ${liveNote}
      <ul class="recap-list">${takeaways}</ul>
      <p class="muted">
        This is a <strong>trusted-dealer</strong> teaching demo. Production systems replace the dealer
        with distributed key generation (DKG) and add authenticated channels, replay protection, and
        secure key storage. See <span class="mono">THREAT_MODEL.md</span>.
      </p>
    </section>
  `;
};
