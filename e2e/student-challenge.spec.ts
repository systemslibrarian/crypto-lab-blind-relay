import { expect, test, type Page } from '@playwright/test';
import { NARROW, scan } from './gate';
import { assertThisLab } from './identity';

const SOLUTION = `def adversary(oracle) -> int:
    view = oracle.view(None)
    # The relay knows each client address. Map it to the candidate index.
    index_of = {row["client_ip"]: row["index"] for row in view["candidates"]}
    # Collusion: the joined records already pair an address with its request.
    if view["joined_view"]:
        row = next(row for row in view["joined_view"] if row["request"] == "sensitive")
        return index_of[row["client_ip"]]
    # The gateway knows which request is sensitive, but not who sent it.
    target = next(row for row in view["gateway_view"] if row["request"] == "sensitive")
    if view["mode"] == "size":
        # Without padding, a request has the same ciphertext size in both logs.
        row = next(row for row in view["relay_view"] if row["size"] == target["size"])
        return index_of[row["client_ip"]]
    if view["mode"] == "timing":
        # A request reaches the gateway 2 ms after the relay: take the closest relay time.
        row = min(view["relay_view"], key=lambda item: abs(target["at_ms"] - item["at_ms"]))
        return index_of[row["client_ip"]]
    # Equal sizes and equal times: nothing links the two logs. Any guess is right half the time.
    return 0
`;

// The control: the timing join without the gateway. It guesses that the earlier relay row is sensitive.
const EARLIEST_RELAY_ROW = `def adversary(oracle) -> int:
    view = oracle.view(None)
    index_of = {row["client_ip"]: row["index"] for row in view["candidates"]}
    row = min(view["relay_view"], key=lambda item: item["at_ms"])
    return index_of[row["client_ip"]]
`;

async function enter(page: Page): Promise<void> {
  await assertThisLab(page, '#challenge');
  await expect(page.locator('#student-code')).toBeVisible();
}

async function select(page: Page, id: string): Promise<void> {
  await page.locator('#student-exercise').selectOption(id);
  await expect(page.locator('#student-exercise')).toHaveValue(id);
}

async function loadWorked(page: Page): Promise<void> {
  const details = page.locator('#student-worked');
  if (!(await details.evaluate((element: HTMLDetailsElement) => element.open))) {
    await details.locator('> summary').click();
  }
  await page.locator('#student-load-worked').click();
}

async function runBatch(page: Page, trials: number): Promise<number> {
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

test.describe.serial('shared Python Challenge', () => {
  test.describe.configure({ timeout: 240_000 });
  test('uses the standard entry, anchor, order, immutable pins and Python-only starter without loading Pyodide', async ({ page }) => {
    const pythonRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) pythonRequests.push(request.url());
    });
    await assertThisLab(page, '.');
    const callout = page.locator('.challenge-callout');
    await expect(callout).toHaveText('🎯 Challenge — write your own attack in Python and measure it →');
    await expect(page.locator('.cl-hero + .challenge-callout')).toHaveCount(1);
    await callout.locator('a').click();
    await expect(page).toHaveURL(/#challenge$/);
    for (const anchor of ['student-adversary', 'attack-challenge', 'challenge']) {
      await page.goto(`#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#student-code')).toBeVisible();
    }
    await expect(page.locator('#challenge h2')).toHaveText('Challenge');
    await expect(page.locator('.challenge-kind')).toHaveText('Distinguish');
    await expect(page.locator('.challenge-level')).toHaveText('Advanced');
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    await expect(page.locator('input[name="student-language"]')).toHaveCount(0);
    await expect(page.locator('#student-code')).toHaveValue(/^def adversary\(oracle\) -> int:/);
    expect(
      await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
        nodes.map((node) => (node as HTMLElement).dataset.challengePart),
      ),
    ).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);
    await expect(page.locator('#student-python-kit a')).toHaveAttribute('href', 'blind-relay-python-kit.zip');
    expect(pythonRequests).toEqual([]);
  });

  test('worked observer reaches every independently derived linked-view prediction', async ({ page }) => {
    await enter(page);
    for (const id of ['relay-joined', 'relay-size', 'relay-timing']) {
      await select(page, id);
      await loadWorked(page);
      await expect(page.locator('#student-code')).toHaveValue(SOLUTION);
      expect(await runBatch(page, 10), id).toBe(10);
    }
  });

  test('without the join, the relay clock alone and the equalized logs stay at chance', async ({ page }) => {
    // 200 fair games: a program with no link wins Binomial(200, 1/2) games, mean 100 and standard
    // deviation about 7. The bounds 60 and 140 are more than 5.6 standard deviations away.
    await enter(page);
    await select(page, 'relay-timing');
    await page.locator('#student-code').fill(EARLIEST_RELAY_ROW);
    const earliest = await runBatch(page, 200);
    expect(earliest).toBeGreaterThan(60);
    expect(earliest).toBeLessThan(140);
    await select(page, 'relay-equalized');
    await page.locator('#student-code').fill(SOLUTION);
    const equalized = await runBatch(page, 200);
    expect(equalized).toBeGreaterThan(60);
    expect(equalized).toBeLessThan(140);
  });

  test('the quick reference describes view and a 0 or 1 answer, not another game', async ({ page }) => {
    await enter(page);
    const reference = page.locator('#student-python-reference');
    await expect(reference).toContainText('oracle.view(None)');
    await expect(reference).toContainText('return 0');
    await expect(reference).not.toContainText('oracle.encrypt');
    await expect(reference).not.toContainText('return m, t');
    await expect(page.locator('#student-code-help')).toContainText('at_ms');
  });

  test('edits retire results, no-op events preserve them, reruns are fresh, and duplicates are ignored', async ({ page }) => {
    await enter(page);
    await select(page, 'relay-size');
    await page.locator('#student-code').fill(SOLUTION);
    await page.locator('#student-trials').fill('10');
    await page.locator('#student-run').click();
    await page.locator('#student-run').dispatchEvent('click');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
    const first = await page.locator('#student-state').getAttribute('data-run-id');
    await expect(page.locator('#student-batches-attempted')).toHaveText('1');
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', first!);
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
    const second = await page.locator('#student-state').getAttribute('data-run-id');
    expect(second).not.toBe(first);
    await expect(page.locator('#student-batches-attempted')).toHaveText('2');
    await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    return 1\n');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired');
    await expect(page.locator('#student-state')).toContainText('Run again');
    await expect(page.locator('#student-success')).toHaveText('—');
  });

  test('fail-closed errors identify wrong types, oracle refusal, exception, timeout and recovery', async ({ page }) => {
    await enter(page);
    for (const [source, message] of [
      ['def adversary(oracle) -> int:\n    return 2\n', 'must return the number 0 or 1'],
      ['def adversary(oracle) -> int:\n    oracle.view(1)\n    return 0\n', 'Call view(None)'],
      [
        'def adversary(oracle) -> int:\n    oracle.view(None)\n    oracle.view(None)\n    return 0\n',
        'one view(None) call',
      ],
      ["def adversary(oracle) -> int:\n    raise ValueError('student boom')\n", 'student boom'],
      [
        'def adversary(oracle) -> int:\n    try:\n        oracle.view(1)\n    except Exception:\n        pass\n    return 0\n',
        'Call view(None)',
      ],
      ['def adversary(oracle) -> int:\n    oracle.view()\n    return 0\n', 'Call view(None)'],
      ['def adversary(oracle) -> int:\n    return oracle.bit\n', "has no method 'bit'"],
    ] as const) {
      await page.locator('#student-code').fill(source);
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
      await expect(page.locator('#student-state')).toContainText(message);
      await expect(page.locator('#student-completed')).toHaveText('0');
    }
    await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    while True:\n        pass\n');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
    await expect(page.locator('#student-state')).toContainText('time limit');
    await select(page, 'relay-size');
    await page.locator('#student-code').fill(SOLUTION);
    expect(await runBatch(page, 10)).toBe(10);
  });

  test('runtime-load failure names the cause, links the kit, and recovers', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.fulfill({ status: 404, body: 'gone' }));
    await enter(page);
    await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    return 0\n');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 60_000 });
    await expect(page.locator('#student-state')).toContainText('Python could not be loaded');
    await expect(page.locator('#student-python-fallback a')).toHaveAttribute('href', 'blind-relay-python-kit.zip');
    await page.unroute('**/pyodide/**');
    await select(page, 'relay-size');
    await page.locator('#student-code').fill(SOLUTION);
    expect(await runBatch(page, 10)).toBe(10);
  });

  test('sharing puts only code in the fragment, refuses oversize code and never auto-runs imports', async ({ page, context }) => {
    await enter(page);
    await select(page, 'relay-timing');
    const source = 'def adversary(oracle) -> int:\n    return 1  # shared\n';
    await page.locator('#student-code').fill(source);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').inputValue();
    const url = new URL(link);
    expect(url.search).toBe('');
    expect(url.hash.startsWith('#share=')).toBe(true);
    const second = await context.newPage();
    const requests: string[] = [];
    second.on('request', (request) => requests.push(request.url()));
    await second.goto(link);
    await expect(second.locator('#student-code')).toHaveValue(source);
    await expect(second.locator('#student-exercise')).toHaveValue('relay-timing');
    await expect(second.locator('#student-share-status')).toContainText('It has not been run');
    await expect(second.locator('#student-attempted')).toHaveText('0');
    expect(requests.some((request) => request.includes('share='))).toBe(false);
    expect(requests.some((request) => request.includes('/pyodide/'))).toBe(false);

    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\ndef adversary(oracle) -> int:\n    return 0\n`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
  });

  for (const viewport of [{ width: 1280, height: 900 }, NARROW]) {
    test(`Challenge result and error pass accessibility at ${viewport.width}px`, async ({ page }) => {
      test.setTimeout(240_000);
      await page.setViewportSize(viewport);
      await page.emulateMedia({ reducedMotion: 'reduce' });
      await enter(page);
      await select(page, 'relay-size');
      await page.locator('#student-code').fill(SOLUTION);
      expect(await runBatch(page, 10)).toBe(10);
      await page.evaluate(() => window.scrollTo(0, 0));
      await scan(page, `Challenge complete at ${viewport.width}px`);
      await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    return 2\n');
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
      await page.evaluate(() => window.scrollTo(0, 0));
      await scan(page, `Challenge error at ${viewport.width}px`);
    });
  }
});

