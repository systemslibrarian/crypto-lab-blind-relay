import { expect, test } from '@playwright/test';
import { boot } from './gate';

const expected = [
  ['doi:10.17487/rfc9458', 'https://doi.org/10.17487/rfc9458'],
  ['doi:10.17487/rfc9180', 'https://doi.org/10.17487/rfc9180'],
  ['doi:10.1145/358549.358563', 'https://doi.org/10.1145/358549.358563'],
  ['doi:10.2478/popets-2021-0085', 'https://doi.org/10.2478/popets-2021-0085'],
  ['doi:10.14722/ndss.2020.24301', 'https://doi.org/10.14722/ndss.2020.24301'],
  ['doi:10.1109/sp.2005.12', 'https://doi.org/10.1109/sp.2005.12'],
  ['doi:10.1145/2508859.2516651', 'https://doi.org/10.1145/2508859.2516651'],
  ['IACR ePrint 2020/243', 'https://eprint.iacr.org/2020/243'],
] as const;

test('Further reading is visible on initial load outside main in pinned order', async ({ page }) => {
  await boot(page, 'dark');
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  await expect(page.locator('main #further-reading')).toHaveCount(0);
  const links = section.locator('a');
  await expect(links).toHaveCount(expected.length);
  for (let index = 0; index < expected.length; index += 1) {
    await expect(links.nth(index)).toHaveText(expected[index]![0]);
    await expect(links.nth(index)).toHaveAttribute('href', expected[index]![1]);
  }
});
