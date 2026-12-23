import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const SOLUTION = readFileSync(new URL('../python/solutions/three_session_recovery.py', import.meta.url), 'utf8');
const MESSAGES = JSON.parse(readFileSync(new URL('../python/fixtures/messages.json', import.meta.url), 'utf8')) as {
  info_once: string;
  info_argument: string;
  wrong_length: string;
  results: Record<'won' | 'zero' | 'not_reduced' | 'no_match', { title: string; detail: string }>;
};
const NEGATIVE = `def recover(oracle) -> bytes:
    oracle.info()
    return bytes(32)
`;
// The control: the worked solution with its key idea removed. It uses the plain Schnorr
// nonce-reuse algebra on two sessions and forgets the binding nonce e, so it must lose.
const SOLVE_LINE = '_hiding_nonce, _binding_nonce, weighted_share = _solve(rows, values, modulus)';
const CONTROL = SOLUTION.replace(
  SOLVE_LINE,
  'weighted_share = (values[0] - values[1]) * _inverse(rows[0][2] - rows[1][2], modulus) % modulus',
);
const RETURN_LINE = 'return share.to_bytes(32, "little")';

async function runBatch(page: Page, source: string, trials: number): Promise<number> {
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 240_000 });
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

/** Run a program that must stop the run, and return the words the student sees. */
async function runError(page: Page, source: string): Promise<string> {
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill('10');
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 240_000 });
  await expect(page.locator('#student-wins')).toHaveText('0');
  return (await page.locator('#student-state').innerText()).replace(/\s+/g, ' ');
}

test.describe('Python FROST signing-share recovery Challenge', () => {
  test.setTimeout(360_000);

  test('uses the shared panel, exact entry callout, legacy redirects, lazy runtime and reading section', async ({ page }) => {
    const pyodideRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) pyodideRequests.push(request.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    await expect(page.locator('.challenge-kind')).toHaveText('Recover');
    await expect(page.locator('.challenge-level')).toHaveText('Advanced');
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    await expect(page.locator('#student-code')).toHaveValue(/^def recover\(oracle\) -> bytes:/);
    expect(
      await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
        nodes.map((node) => (node as HTMLElement).dataset.challengePart),
      ),
    ).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);
    await expect(page.locator('#student-python-kit a')).toHaveAttribute('href', 'frost-threshold-python-kit.zip');
    await expect(page.locator('#further-reading')).toBeVisible();
    await expect(page.locator('main #further-reading')).toHaveCount(0);
    expect(pyodideRequests).toEqual([]);

    for (const anchor of ['student-adversary', 'attack-challenge', 'challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#student-code')).toBeVisible();
    }
    expect(pyodideRequests).toEqual([]);
  });

  test('recovers every fresh share, rejects the control, and keeps the result lifecycle fail closed', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('./#challenge');
    expect(await runBatch(page, SOLUTION, 10)).toBe(10);
    const firstId = await page.locator('#student-state').getAttribute('data-run-id');

    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', firstId!);

    expect(await runBatch(page, NEGATIVE, 10)).toBe(0);
    const secondId = await page.locator('#student-state').getAttribute('data-run-id');
    expect(secondId).not.toBe(firstId);
    await expect(page.locator('#student-stat-explanation')).toContainText('1/L, about 2^-252, where L is the order of the Ed25519 group');

    await page.locator('#student-run').click();
    await page.locator('#student-run').dispatchEvent('click');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 240_000 });
    expect(await page.locator('#student-state').getAttribute('data-run-id')).not.toBe(secondId);

    await page.locator('#student-code').fill('def recover(oracle) -> bytes:\n    return (bytes(16), bytes(16))\n');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired');
    await expect(page.locator('#student-state')).toContainText('Run again');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 240_000 });
    await expect(page.locator('#student-state')).toContainText('must return bytes');
  });

  test('the two-session control loses, and every loss names the broken win rule', async ({ page }) => {
    expect(CONTROL).not.toBe(SOLUTION);
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('./#challenge');
    expect(await runBatch(page, CONTROL, 10)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText(MESSAGES.results.no_match.title);
    expect(await runBatch(page, SOLUTION.replace(RETURN_LINE, 'return (share + modulus).to_bytes(32, "little")'), 10)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText(MESSAGES.results.not_reduced.title);
    expect(await runBatch(page, readFileSync(new URL('../python/starters/recover.py', import.meta.url), 'utf8'), 10)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText(MESSAGES.results.zero.title);
    // bytearray and oracle.info(None) are accepted, as in the kit.
    expect(await runBatch(page, SOLUTION.replace('public = oracle.info()', 'public = oracle.info(None)')
      .replace(RETURN_LINE, 'return bytearray(share.to_bytes(32, "little"))'), 10)).toBe(10);
    await expect(page.locator('#student-trial')).toContainText(MESSAGES.results.won.title);
    // Python cannot reach the page that holds the game.
    const reach = `import js
def recover(oracle) -> bytes:
    for name in ("parent", "top", "document", "localStorage"):
        try:
            getattr(js, name)
            print("reached", name)
        except AttributeError:
            print("no", name)
    oracle.info()
    return bytes(32)
`;
    expect(await runBatch(page, reach, 10)).toBe(0);
    await expect(page.locator('#student-output')).toContainText('no parent');
    await expect(page.locator('#student-output')).not.toContainText('reached');
  });

  test('misuse stops the run with the words the student sees', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('./#challenge');
    expect(await runError(page, SOLUTION.replace('public = oracle.info()', 'public = oracle.info(1)'))).toContain(MESSAGES.info_argument);
    // A second info() call ends the game, even when the program catches the refusal.
    const twice = SOLUTION.replace('    public = oracle.info()\n', '    public = oracle.info()\n    try:\n        oracle.info()\n    except Exception:\n        pass\n');
    expect(twice).not.toBe(SOLUTION);
    expect(await runError(page, twice)).toContain(MESSAGES.info_once);
    expect(await runError(page, SOLUTION.replace(RETURN_LINE, 'return share.to_bytes(33, "little")')))
      .toContain(MESSAGES.wrong_length.replace('{length}', '33'));
  });

  test('the quick reference shows the little-endian 32-byte numbers of this game', async ({ page }) => {
    await page.goto('./#challenge');
    const reference = page.locator('#student-python-reference');
    await expect(reference).toContainText('x.to_bytes(32, "little")');
    await expect(reference).not.toContainText("to_bytes(16, 'big')");
  });

  test('shared Challenge and Further reading have zero axe violations in the production build', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('./#challenge');
    await expect(page.locator('#student-code')).toBeVisible();
    const results = await new AxeBuilder({ page }).analyze();
    expect(results.violations).toEqual([]);
  });
});
