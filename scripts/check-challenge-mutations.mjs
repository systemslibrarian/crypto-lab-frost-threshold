/** Tier A Challenge mutations. Each production mutant must change the built
 * artifact and fail its named owning assertion in an isolated project copy. */
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temporary = mkdtempSync(join(tmpdir(), 'frost-threshold-challenge-mutations-'));
const sourceFile = 'src/challenge/frost-share-recovery.ts';
const testFile = 'src/challenge/frost-share-recovery.test.ts';
const original = readFileSync(join(root, sourceFile), 'utf8');

const fixtureOwner = 'independently reproduces the Python fixture transcript';
const winOwner = 'checks every win condition fail closed';
const sessionOwner = 'publishes exactly three distinct non-singular equations for a target inside the quorum';
const publicOwner = 'exposes public transcript fields without a signing share or nonce scalar';
const schemaOwner = 'rejects wrong return shapes and a repeated public-info call';
const argumentOwner = 'accepts oracle.info() as [], null or undefined only';
const solutionOwner = 'solution logic wins fresh games; the two-session control and the fixed version lose';
const randomOwner = 'draws every secret with crypto.getRandomValues and gives every game fresh values';
const entropyOwner = 'rejects biased or non-canonical entropy';
const explainOwner = 'explains each broken win rule with the shared texts and keeps a record';

const mutations = [
  ['zero scalar accepted', 'if (candidate <= 0n) return false;', 'if (candidate < 0n) return false;', winOwner],
  ['group order accepted as canonical', 'if (candidate >= ED25519_ORDER) return false;', 'if (candidate > ED25519_ORDER) return false;', winOwner],
  [
    'public-point comparison bypassed',
    'return bytesEqual(BASE.multiply(candidate).toBytes(), verificationShare);',
    'return true || bytesEqual(BASE.multiply(candidate).toBytes(), verificationShare);',
    winOwner,
  ],
  [
    '31-byte recovery accepted',
    'if (raw.length !== SHARE_BYTES) throw',
    'if (raw.length < SHARE_BYTES - 1 || raw.length > SHARE_BYTES) throw',
    schemaOwner,
  ],
  [
    'second public info call accepted',
    'if (infoCalls > INFO_CALLS) throw new Error(texts.info_once);',
    'if (infoCalls > INFO_CALLS + 1) throw new Error(texts.info_once);',
    schemaOwner,
  ],
  [
    'nonempty info argument accepted',
    'if (!noArgument) throw new TypeError(texts.info_argument);',
    'if (false && !noArgument) throw new TypeError(texts.info_argument);',
    argumentOwner,
  ],
  ['oracle.info(None) refused although the page sends it as null', 'const noArgument = argument === null', 'const noArgument = false', argumentOwner],
  [
    'a Python list of numbers accepted as the answer',
    'if (!(raw instanceof Uint8Array)) {',
    'if (Array.isArray(raw)) raw = Uint8Array.from(raw as number[]);\n      if (!(raw instanceof Uint8Array)) {',
    schemaOwner,
  ],
  ['answer not copied before judging', 'return raw.slice();', 'return raw;', schemaOwner],
  [
    'target signer gets a fresh nonce pair in every session',
    'signer.id === targetId && reuseTargetNonces',
    'signer.id === targetId && !reuseTargetNonces',
    solutionOwner,
  ],
  [
    'fixed version still reuses the nonce pair',
    'signer.id === targetId && reuseTargetNonces',
    'signer.id === targetId && (reuseTargetNonces || true)',
    solutionOwner,
  ],
  [
    'secrets drawn with Math.random',
    'const candidate = leBytesToScalar(crypto.getRandomValues(new Uint8Array(32)));',
    'const candidate = leBytesToScalar(Uint8Array.from({ length: 32 }, () => Math.floor(Math.random() * 256)));',
    randomOwner,
  ],
  ['biased target index (no rejection)', 'if (candidate < ceiling) return candidate % limit;', 'if (candidate < ceiling + 256) return candidate % limit;', entropyOwner],
  [
    'zero or out-of-range entropy accepted',
    'if (value <= 0n || value >= ED25519_ORDER) throw',
    'if (value < 0n) throw',
    entropyOwner,
  ],
  ['zero explained as a mismatch', 'if (candidate === 0n) return { won, ...texts.results.zero };', 'if (candidate === 0n) return { won, ...texts.results.no_match };', explainOwner],
  [
    'unreduced number explained as a mismatch',
    'if (candidate >= ED25519_ORDER) return { won, ...texts.results.not_reduced };',
    'if (candidate >= ED25519_ORDER) return { won, ...texts.results.no_match };',
    explainOwner,
  ],
  ['winning title shown for every answer', 'if (won) return { won, ...texts.results.won };', 'if (true) return { won, ...texts.results.won };', explainOwner],
  [
    'record miscounts the info calls',
    "infoCalls: log.filter((entry) => entry.method === 'info').length,",
    "infoCalls: log.filter((entry) => entry.method === 'info').length - 1,",
    explainOwner,
  ],
  ['two sessions advertised as sufficient', 'export const SESSION_COUNT = 3;', 'export const SESSION_COUNT = 2;', sessionOwner],
  [
    'singular determinant accepted',
    'export function determinant3(rows: readonly [Row3, Row3, Row3]): bigint {',
    'export function determinant3(rows: readonly [Row3, Row3, Row3]): bigint {\n  if (rows.length === 3) return 1n;',
    sessionOwner,
  ],
  ['duplicate messages accepted', 'session ${index + 1}`', 'session ${index - index + 1}`', sessionOwner],
  [
    'target omitted from published signing set',
    'signing_set: signingIds.map(Number),',
    'signing_set: signingIds.slice(1).map(Number),',
    sessionOwner,
  ],
  ['binding factor removed from transcript', 'rho: scalarToLe32(session.rho),', 'rho: scalarToLe32(0n),', fixtureOwner],
  ['group order reduced as a scalar', 'let remaining = value;', 'let remaining = mod(value);', sessionOwner],
  [
    'wrong public point substituted for verification share',
    'const verificationShare = BASE.multiply(target.share).toBytes();',
    'const verificationShare = BASE.multiply(mod(target.share + 1n)).toBytes();',
    fixtureOwner,
  ],
  ['secret share leaked through curve field', "curve: 'Ed25519',", 'curve: target.share.toString(),', publicOwner],
];

function run(command, args) {
  return spawnSync(command, args, {
    cwd: temporary,
    encoding: 'utf8',
    timeout: 600_000,
    maxBuffer: 32 * 1024 * 1024,
  });
}

function requirePass(command, args, label) {
  const result = run(command, args);
  if (result.error || result.status !== 0) throw new Error(`${label}\n${result.stdout}\n${result.stderr}`);
  return result;
}

function artifactHash() {
  const dist = join(temporary, 'dist');
  const files = [];
  const walk = (directory) => {
    for (const entry of readdirSync(directory).sort()) {
      const path = join(directory, entry);
      if (statSync(path).isDirectory()) walk(path);
      else files.push(path);
    }
  };
  walk(dist);
  const hash = createHash('sha256');
  for (const file of files) {
    hash.update(relative(dist, file));
    hash.update(readFileSync(file));
  }
  return hash.digest('hex');
}

const build = () => {
  requirePass('npm', ['run', 'build'], 'production build failed');
  return artifactHash();
};
const test = () => run('npx', ['vitest', 'run', testFile]);
const restore = () => writeFileSync(join(temporary, sourceFile), original);
const skipped = new Set([
  '.git', 'node_modules', 'dist', 'coverage', 'test-results', 'playwright-report',
  'mutation-logs', '__pycache__',
]);
const evidence = {
  recordedAt: new Date().toISOString(),
  source: sourceFile,
  baselinePassed: false,
  baselineArtifactSha256: '',
  sourceSha256: createHash('sha256').update(original).digest('hex'),
  mutations: [],
  restored: false,
  restoredArtifactSha256: '',
  allKilled: false,
};

try {
  cpSync(root, temporary, {
    recursive: true,
    filter: (path) => !relative(root, path).split(/[\\/]/).some((part) => skipped.has(part)),
  });
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');
  const baselineTest = test();
  if (baselineTest.status !== 0) throw new Error(`baseline focused test failed\n${baselineTest.stdout}\n${baselineTest.stderr}`);
  evidence.baselinePassed = true;
  evidence.baselineArtifactSha256 = build();

  for (const [name, before, after, owner] of mutations) {
    restore();
    const current = readFileSync(join(temporary, sourceFile), 'utf8');
    if (current.split(before).length !== 2) throw new Error(`${name}: mutation anchor must occur exactly once`);
    writeFileSync(join(temporary, sourceFile), current.replace(before, after));
    const mutantArtifactSha256 = build();
    if (mutantArtifactSha256 === evidence.baselineArtifactSha256) throw new Error(`${name}: production artifact did not change`);
    const result = test();
    const output = (result.stdout + result.stderr).replace(/\x1b\[[0-9;]*m/g, '');
    if (result.status === 0 || !output.includes(owner) || !/AssertionError|expected|Error:/.test(output)) {
      throw new Error(`${name}: named owner did not kill the mutant\n${output}`);
    }
    evidence.mutations.push({ name, owner, mutantArtifactSha256, killed: true });
    console.log(`KILLED: ${name} (${owner}).`);
  }

  restore();
  const restoredTest = test();
  evidence.restoredArtifactSha256 = build();
  evidence.restored = restoredTest.status === 0
    && evidence.restoredArtifactSha256 === evidence.baselineArtifactSha256
    && readFileSync(join(temporary, sourceFile), 'utf8') === original
    && readFileSync(join(root, sourceFile), 'utf8') === original;
  if (!evidence.restored) throw new Error('restoration did not return the exact source, artifact and passing test');
  evidence.allKilled = evidence.mutations.length === mutations.length;
  writeFileSync(join(root, 'mutation-evidence-challenge.json'), `${JSON.stringify(evidence, null, 2)}\n`);
  console.log(`All ${mutations.length} Challenge mutations were killed; exact artifact and focused tests restored.`);
} finally {
  rmSync(temporary, { recursive: true, force: true });
}
