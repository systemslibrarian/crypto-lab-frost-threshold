import { expect, test } from '@playwright/test';

const EXPECTED = [
  'https://doi.org/10.1145/359168.359176',
  'https://doi.org/10.17487/RFC9591',
  'https://eprint.iacr.org/2020/852',
  'https://doi.org/10.1007/BF00196725',
  'https://doi.org/10.1007/978-3-540-72540-4_13',
  'https://doi.org/10.1145/3372297.3417236',
  'https://doi.org/10.1109/sp.2019.00050',
  'https://eprint.iacr.org/2026/563',
] as const;

test('Further reading is initially visible outside main with pinned sources and matching DOI text', async ({ page }) => {
  await page.goto('.');
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(page.locator('main #further-reading')).toHaveCount(0);
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  await expect(section.locator('li')).toHaveCount(8);
  expect(await section.locator('li > a').evaluateAll((links) => links.map((link) => (link as HTMLAnchorElement).href))).toEqual(EXPECTED);
  for (const link of await section.locator('a[href^="https://doi.org/"]').all()) {
    const href = await link.getAttribute('href');
    await expect(link).toHaveText(`doi:${href!.replace('https://doi.org/', '')}`);
  }
});

test('the old address #lecture-reading still lands on Further reading, under the top bar', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('./#lecture-reading');
  await expect(page).toHaveURL(/#further-reading$/);
  await expect(page.locator('#further-reading-title')).toBeInViewport();
  const bar = (await page.locator('.cl-topbar').boundingBox())!;
  const section = (await page.locator('#further-reading').boundingBox())!;
  expect(section.y).toBeGreaterThanOrEqual(bar.y + bar.height);
});
