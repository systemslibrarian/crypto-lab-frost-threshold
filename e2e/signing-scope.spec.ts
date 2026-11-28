import { expect, test } from '@playwright/test';

test('the landing page distinguishes dealer custody, quorum signing and signer records', async ({ page }) => {
  await page.goto('./');
  await expect(page.locator('.cl-hero-why')).toContainText('This browser runs the dealer and holds all shares');
  const recap = page.locator('.recap-list');
  await expect(recap).toContainText('A quorum holding enough shares can reconstruct the secret');
  await expect(recap).toContainText('The signature has no signer list');
  await expect(recap).toContainText('signing transcripts can still identify participants');
});
