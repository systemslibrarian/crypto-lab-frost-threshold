import type { FrostSession } from '../ui/state';

/**
 * A tiny, honest illustration of Shamir's threshold property — the foundation of
 * FROST key generation. We plot a degree (t-1) polynomial over a small prime
 * field and mark each participant's share as a point (i, f(i)). The learner can
 * toggle between showing t-1 points (under threshold: p polynomials within the
 * degree bound fit, so the secret f(0) is undetermined) and t points (the
 * polynomial locks in: f(0) = key).
 *
 * This is a VISUAL of the same math the real WASM keygen performs; it is not the
 * live keygen output (those shares are 32-byte scalars over the 2^252-ish Ed25519
 * field — not plottable). The prime here (p=97) and the toy polynomial exist only
 * to make the geometry legible. The security PARAMETERS in the actual protocol are
 * untouched: this panel teaches the shape of the guarantee, nothing signs with it.
 */

// A small prime field so points fit on a readable axis. Purely illustrative.
export const SHAMIR_FIELD_P = 97;

// A fixed illustrative polynomial per (t): constant term = "the secret", higher
// coefficients are arbitrary-but-fixed so the picture is stable across renders.
// coeffs[0] is f(0), the secret. Degree is t-1.
const COEFFS_BY_T: Record<number, number[]> = {
  2: [55, 9], // f(x) = 55 + 9x
  3: [55, 7, 4], // f(x) = 55 + 7x + 4x^2
  4: [55, 5, 3, 2],
  5: [55, 6, 2, 3, 1],
  6: [55, 4, 3, 2, 1, 1],
  7: [55, 3, 2, 2, 1, 1, 1]
};

const SECRET = 55; // constant term of every illustrative polynomial above

const mod = (value: number): number =>
  ((value % SHAMIR_FIELD_P) + SHAMIR_FIELD_P) % SHAMIR_FIELD_P;

export const evalToyPolynomial = (coeffs: number[], x: number): number => {
  let acc = 0;
  for (let i = coeffs.length - 1; i >= 0; i -= 1) {
    acc = mod(acc * x + (coeffs[i] ?? 0));
  }
  return acc;
};

const multiplyByLinearFactor = (coeffs: number[], root: number): number[] => {
  const product = Array<number>(coeffs.length + 1).fill(0);
  coeffs.forEach((coefficient, index) => {
    product[index] = mod((product[index] ?? 0) - root * coefficient);
    product[index + 1] = mod((product[index + 1] ?? 0) + coefficient);
  });
  return product;
};

/**
 * If f is one polynomial through the shown x coordinates, then
 * f_a(x) = f(x) + a * product(x - x_i) is another for every a in F_p.
 * The vanishing product is zero at every shown x_i but non-zero at x=0,
 * because participant identifiers are non-zero. Thus all p choices fit the
 * shown shares and give p different candidate secrets.
 */
export const ghostPolynomialsForShownPoints = (
  coeffs: number[],
  shownXs: number[],
  scales: number[] = [0, 1, 2],
): number[][] => {
  const vanishing = shownXs.reduce(
    (current, x) => multiplyByLinearFactor(current, mod(x)),
    [1],
  );
  return scales.map((scale) => {
    const length = Math.max(coeffs.length, vanishing.length);
    return Array.from({ length }, (_, index) =>
      mod((coeffs[index] ?? 0) + scale * (vanishing[index] ?? 0)),
    );
  });
};

// Plot geometry
const W = 460;
const H = 274;
const PAD_L = 40;
const PAD_R = 16;
const PAD_T = 30; // room above the plot for the f(0) label, clear of every point label
const PAD_B = 34;
const X_MAX = 8; // show x from 0..8 (participant ids are 1..n<=7)
const Y_MAX = SHAMIR_FIELD_P; // 0..96

const sx = (x: number): number => PAD_L + (x / X_MAX) * (W - PAD_L - PAD_R);
const sy = (y: number): number => H - PAD_B - (y / Y_MAX) * (H - PAD_T - PAD_B);

/** Draw the discrete F_97 evaluations; connecting segments are only a visual guide. */
const fieldTracePath = (coeffs: number[]): string => {
  const points = Array.from({ length: X_MAX + 1 }, (_, x) =>
    `${sx(x).toFixed(1)},${sy(evalToyPolynomial(coeffs, x)).toFixed(1)}`,
  );
  return `M ${points.join(' L ')}`;
};

export const renderShamirPlot = (session: FrostSession, revealAll: boolean): string => {
  const t = session.config.threshold;
  const n = session.config.numParticipants;
  const coeffs = COEFFS_BY_T[t] ?? COEFFS_BY_T[3] ?? [SECRET, 7, 4];

  // Participant share points: (i, f(i) mod p) for i = 1..n.
  const allPoints = Array.from({ length: n }, (_, idx) => {
    const x = idx + 1;
    return { x, y: evalToyPolynomial(coeffs, x) };
  });

  // Under threshold we deliberately reveal only t-1 of the points.
  const shownCount = revealAll ? Math.min(t, n) : t - 1;
  const shown = allPoints.slice(0, shownCount);
  const hidden = allPoints.slice(shownCount);

  // Axis ticks
  const xTicks = Array.from({ length: X_MAX + 1 }, (_, i) => i)
    .map(
      (i) =>
        `<line x1="${sx(i)}" y1="${H - PAD_B}" x2="${sx(i)}" y2="${H - PAD_B + 4}" class="sp-tick" />
         <text x="${sx(i)}" y="${H - PAD_B + 16}" class="sp-axis-txt" text-anchor="middle">${i}</text>`
    )
    .join('');

  const pointDots = shown
    .map(
      (p) =>
        `<circle cx="${sx(p.x)}" cy="${sy(p.y)}" r="5" class="sp-pt-shown" />
         <text x="${sx(p.x)}" y="${sy(p.y) - 9}" class="sp-pt-lbl" text-anchor="middle">P${p.x}</text>`
    )
    .join('');

  const hiddenDots = hidden
    .map((p) => `<circle cx="${sx(p.x)}" cy="${sy(p.y)}" r="4" class="sp-pt-hidden" />`)
    .join('');

  const underThresholdPolynomials = revealAll
    ? []
    : ghostPolynomialsForShownPoints(coeffs, shown.map((point) => point.x));

  // The secret marker at x=0. Under threshold, display several honest candidates.
  const secretMarker = revealAll
    ? `<circle cx="${sx(0)}" cy="${sy(SECRET)}" r="6" class="sp-secret-locked" />
       <text x="${sx(0) + 8}" y="${sy(SECRET) - 8}" class="sp-secret-lbl">f(0) = key</text>`
    : `${underThresholdPolynomials
        .map((candidate) => {
          const secret = evalToyPolynomial(candidate, 0);
          return `<circle cx="${sx(0)}" cy="${sy(secret)}" r="5" class="sp-secret-unknown" />`;
        })
        .join('')}
       <text x="${sx(0) + 8}" y="12" class="sp-secret-lbl sp-secret-lbl-q">possible f(0) values</text>`;

  // When under threshold, draw several ghost traces that ALL pass through the
  // shown points but disagree at x=0 — the visual proof that fewer than t points
  // leave the secret undetermined.
  const ghostCurves = !revealAll
    ? underThresholdPolynomials
        .map((candidate) => `<path d="${fieldTracePath(candidate)}" class="sp-ghost" fill="none" />`)
        .join('')
    : `<path d="${fieldTracePath(coeffs)}" class="sp-curve" fill="none" />`;

  const caption = revealAll
    ? `<strong>t points → the polynomial locks in.</strong> With <em>t = ${t}</em> shares, exactly one polynomial of degree at most ${t - 1} fits. Evaluate it at x = 0 and you recover the constant term — the group secret. That is why <em>any</em> t shares are enough to reconstruct. The connected segments are only a visual guide between discrete F<sub>97</sub> evaluations.`
    : `<strong>t − 1 points → nothing leaks.</strong> Over this finite field, exactly <em>${SHAMIR_FIELD_P}</em> polynomials of degree at most ${t - 1} fit these <em>${t - 1}</em> points, one for each possible f(0); the three traces are examples. The secret is <em>undetermined</em>. Lines only connect discrete F<sub>97</sub> evaluations for readability; they are not real-number polynomial geometry.`;

  return `
    <div class="shamir-plot">
      <div class="sp-controls" role="group" aria-label="Reveal how many shares">
        <button
          type="button"
          id="sp-toggle-under"
          class="sp-btn ${!revealAll ? 'sp-btn-on' : ''}"
          aria-pressed="${!revealAll}"
        >Reveal t − 1 shares</button>
        <button
          type="button"
          id="sp-toggle-full"
          class="sp-btn ${revealAll ? 'sp-btn-on' : ''}"
          aria-pressed="${revealAll}"
        >Reveal t shares</button>
      </div>
      <figure class="sp-figure">
        <svg
          viewBox="0 0 ${W} ${H}"
          class="sp-svg"
          role="img"
          aria-label="${
            revealAll
              ? `Discrete finite-field trace of a polynomial of degree at most ${t - 1} with ${shownCount} share points marked; one polynomial fits and its value at x equals zero is the recovered secret key.`
              : `Discrete finite-field traces with ${shownCount} share points marked; several different fitting polynomials reach different values at x equals zero, so the secret is undetermined.`
          }"
        >
          <line x1="${sx(0)}" y1="${PAD_T}" x2="${sx(0)}" y2="${H - PAD_B}" class="sp-axis" />
          <line x1="${sx(0)}" y1="${H - PAD_B}" x2="${W - PAD_R}" y2="${H - PAD_B}" class="sp-axis" />
          ${xTicks}
          <text x="${(W + PAD_L) / 2}" y="${H - 4}" class="sp-axis-txt" text-anchor="middle">participant id (x)</text>
          ${ghostCurves}
          ${hiddenDots}
          ${pointDots}
          ${secretMarker}
        </svg>
        <figcaption class="sp-caption">${caption}</figcaption>
      </figure>
    </div>
  `;
};
