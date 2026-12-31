import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import fixtures from '../../python/fixtures/vectors.json';
import { PYTHON_SOLUTION, PYTHON_STARTER } from '../student-challenge';
import {
  BLIND_RELAY_MODES,
  buildChallengeView,
  createBlindRelayChallenge,
  type BlindRelayMode,
  type BlindRelayPlatform,
  type BlindRelayView,
} from './blind-relay';

function platform(bit: 0 | 1, swap: boolean, baseMs = 4, routineFirst = false): BlindRelayPlatform {
  const values = [bit, Number(swap), baseMs, Number(routineFirst)];
  return {
    randomByte: () => values.shift()!,
    observe: async (padTo) =>
      padTo === undefined
        ? { sensitiveSize: 112, routineSize: 96 }
        : { sensitiveSize: 311, routineSize: 311 },
  };
}

async function viewFor(mode: BlindRelayMode, bit: 0 | 1, swap = false, routineFirst = false): Promise<BlindRelayView> {
  const game = await createBlindRelayChallenge(mode, platform(bit, swap, 4, routineFirst));
  return (await game.oracles.view(null)) as unknown as BlindRelayView;
}

function knownAttack(view: BlindRelayView): 0 | 1 {
  const candidates = new Map(view.candidates.map((candidate) => [candidate.client_ip, candidate.index]));
  const joined = view.joined_view.find((row) => row.request === 'sensitive');
  if (joined) return candidates.get(joined.client_ip)!;
  const target = view.gateway_view.find((row) => row.request === 'sensitive')!;
  if (view.mode === 'size') {
    return candidates.get(view.relay_view.find((row) => row.size === target.size)!.client_ip)!;
  }
  if (view.mode === 'timing') {
    const row = [...view.relay_view].sort(
      (left, right) => Math.abs(target.at_ms - left.at_ms) - Math.abs(target.at_ms - right.at_ms),
    )[0]!;
    return candidates.get(row.client_ip)!;
  }
  return 0;
}

describe('Blind Relay Challenge', () => {
  it('reproduces every shared browser/Python fixture', () => {
    for (const fixture of fixtures) {
      const actual = buildChallengeView({
        mode: fixture.mode as BlindRelayMode,
        bit: fixture.bit as 0 | 1,
        candidateSwap: fixture.candidate_swap,
        sensitiveSize: fixture.sensitive_size,
        routineSize: fixture.routine_size,
        baseMs: fixture.base_ms,
        routineFirst: 'routine_first' in fixture ? fixture.routine_first : false,
      });
      expect(actual, fixture.name).toEqual(fixture.view);
    }
  });

  it('makes the equalized projection identical under both hidden candidates', () => {
    const common = {
      mode: 'equalized' as const,
      candidateSwap: false,
      sensitiveSize: 311,
      routineSize: 311,
      baseMs: 7,
    };
    expect(buildChallengeView({ ...common, bit: 0 })).toEqual(buildChallengeView({ ...common, bit: 1 }));
  });

  it('lets the known observer win each deliberately linked construction for both candidates and roster orders', async () => {
    for (const mode of ['joined', 'size', 'timing'] as const) {
      for (const bit of [0, 1] as const) {
        for (const swap of [false, true]) {
          for (const routineFirst of [false, true]) {
            const game = await createBlindRelayChallenge(mode, platform(bit, swap, 4, routineFirst));
            const view = (await game.oracles.view(null)) as unknown as BlindRelayView;
            expect((await game.finish(knownAttack(view))).won, `${mode}/${bit}/${swap}/${routineFirst}`).toBe(true);
          }
        }
      }
    }
  });

  it('keeps the declared modes and projection fields stable', async () => {
    expect(BLIND_RELAY_MODES).toEqual(['equalized', 'joined', 'size', 'timing']);
    for (const mode of BLIND_RELAY_MODES) {
      const view = await viewFor(mode, 0);
      expect(view.mode).toBe(mode);
      expect(view.candidates).toHaveLength(2);
      expect(view.relay_view).toHaveLength(2);
      expect(view.gateway_view).toHaveLength(2);
      expect(view.joined_view).toHaveLength(mode === 'joined' ? 2 : 0);
    }
  });

  it('uses unequal real request sizes only for the size construction and pads every control', async () => {
    const observed: Array<number | undefined> = [];
    for (const mode of BLIND_RELAY_MODES) {
      const values = [0, 0, 0, 0];
      await createBlindRelayChallenge(mode, {
        randomByte: () => values.shift()!,
        observe: async (padTo) => {
          observed.push(padTo);
          return mode === 'size'
            ? { sensitiveSize: 112, routineSize: 96 }
            : { sensitiveSize: 311, routineSize: 311 };
        },
      });
    }
    expect(observed).toEqual([256, 256, undefined, 256]);
  });

  it('samples the hidden candidate and roster order from independent platform bytes', async () => {
    const game = await createBlindRelayChallenge('equalized', platform(1, true, 17));
    const view = (await game.oracles.view(null)) as unknown as BlindRelayView;
    expect(view.candidates).toEqual([
      { index: 0, client_ip: '203.0.113.21' },
      { index: 1, client_ip: '203.0.113.7' },
    ]);
    expect((await game.finish(1)).won).toBe(true);
  });

  it('fails closed on malformed, repeated and post-game calls and wrong results', async () => {
    const malformed = await createBlindRelayChallenge('equalized', platform(0, false));
    await expect(malformed.oracles.view(1)).rejects.toThrow(/view\(None\)/);
    await expect(malformed.oracles.view(null)).rejects.toThrow(/view\(None\)/);
    await expect(Promise.resolve().then(() => malformed.finish(0))).rejects.toThrow(/view\(None\)/);
    for (const raw of ['0', true, false, 2, -1, 0.5, null, undefined, [1], { guess: 1 }]) {
      expect(() => malformed.parseResult(raw), String(raw)).toThrow(/integer 0 or 1/);
    }
    expect(malformed.parseResult(0)).toBe(0);
    expect(malformed.parseResult(1)).toBe(1);

    const caught = await createBlindRelayChallenge('timing', platform(1, false));
    await expect(caught.oracles.view([])).rejects.toThrow(/view\(None\)/);
    await expect(caught.oracles.view([null, null])).rejects.toThrow(/view\(None\)/);
    await expect(Promise.resolve().then(() => caught.finish(1))).rejects.toThrow(/view\(None\)/);

    const repeated = await createBlindRelayChallenge('joined', platform(0, false));
    await repeated.oracles.view(null);
    await expect(repeated.oracles.view(null)).rejects.toThrow(/one view/);
    await expect(repeated.oracles.view(null)).rejects.toThrow(/one view/);

    const closed = await createBlindRelayChallenge('size', platform(1, true));
    const view = (await closed.oracles.view(null)) as unknown as BlindRelayView;
    await closed.finish(knownAttack(view));
    await expect(closed.oracles.view(null)).rejects.toThrow(/already closed/);
  });

  it('uses the fixed synthetic request-size profile independently documented by the kit', () => {
    const kit = readFileSync('python/labkit/game.py', 'utf8');
    expect(kit).toContain('PADDED_SIZE = 311');
    expect(kit).toContain('SENSITIVE_SIZE = 112');
    expect(kit).toContain('ROUTINE_SIZE = 96');
  });

  it('samples which request the sparse clock sends first from its own platform byte', async () => {
    const earliestRow = (view: BlindRelayView): 0 | 1 => {
      const candidates = new Map(view.candidates.map((candidate) => [candidate.client_ip, candidate.index]));
      const first = [...view.relay_view].sort((left, right) => left.at_ms - right.at_ms)[0]!;
      return candidates.get(first.client_ip)!;
    };
    const sensitiveFirst = await viewFor('timing', 0, false, false);
    expect(sensitiveFirst.relay_view).toEqual([
      { client_ip: '203.0.113.21', size: 311, at_ms: 24 },
      { client_ip: '203.0.113.7', size: 311, at_ms: 4 },
    ]);
    const routineFirst = await viewFor('timing', 0, false, true);
    expect(routineFirst.relay_view).toEqual([
      { client_ip: '203.0.113.21', size: 311, at_ms: 4 },
      { client_ip: '203.0.113.7', size: 311, at_ms: 24 },
    ]);
    expect(routineFirst.gateway_view).toEqual([
      { request: 'routine', size: 311, at_ms: 6 },
      { request: 'sensitive', size: 311, at_ms: 26 },
    ]);
    // The control: guessing that the earlier relay row is sensitive, without the gateway, is wrong when the routine request goes first.
    expect(earliestRow(sensitiveFirst)).toBe(0);
    expect(earliestRow(routineFirst)).toBe(1);
    expect(knownAttack(routineFirst)).toBe(0);
    // The order bit changes nothing outside the timing construction.
    for (const mode of ['equalized', 'joined', 'size'] as const) {
      expect(await viewFor(mode, 1, true, true), mode).toEqual(await viewFor(mode, 1, true, false));
    }
  });

  it('keeps the hidden candidate out of the gateway records alone, and out of the relay records alone except by size', () => {
    const observed = (mode: BlindRelayMode, bit: 0 | 1, part: (view: BlindRelayView) => unknown): string[] => {
      const seen: string[] = [];
      for (const candidateSwap of [false, true]) {
        for (let baseMs = 0; baseMs < 32; baseMs += 1) {
          for (const routineFirst of [false, true]) {
            const sizes = mode === 'size' ? { sensitiveSize: 112, routineSize: 96 } : { sensitiveSize: 311, routineSize: 311 };
            seen.push(JSON.stringify(part(buildChallengeView({ mode, bit, candidateSwap, baseMs, routineFirst, ...sizes }))));
          }
        }
      }
      return seen.sort();
    };
    const relayAlone = (view: BlindRelayView) => [view.candidates, view.relay_view];
    const gatewayAlone = (view: BlindRelayView) => [view.candidates, view.gateway_view];
    // Equalized and sparse timing: whatever the relay saw happens as often under either hidden candidate.
    for (const mode of ['equalized', 'timing'] as const) {
      expect(observed(mode, 0, relayAlone), mode).toEqual(observed(mode, 1, relayAlone));
    }
    // Unique sizes: the sensitive request is the longer one, so the relay's records alone tell the candidates apart.
    expect(observed('size', 0, relayAlone)).not.toEqual(observed('size', 1, relayAlone));
    // The gateway never sees a client address.
    for (const mode of BLIND_RELAY_MODES) {
      expect(observed(mode, 0, gatewayAlone), mode).toEqual(observed(mode, 1, gatewayAlone));
    }
    // Only the join of both logs decides the game in the timing construction.
    expect(observed('timing', 0, (view) => knownAttack(view))).not.toEqual(observed('timing', 1, (view) => knownAttack(view)));
  });

  // 40 games make 80 real HPKE exchanges: about 1.5 s alone, and more than the default 5 s on a busy
  // machine that runs every test file at once. The longer limit changes no assertion.
  it('draws fresh candidates, roster orders and timing orders from crypto randomness on the page', { timeout: 60_000 }, async () => {
    const bits = new Set<number>();
    const rosters = new Set<string>();
    const orders = new Set<string>();
    for (let trial = 0; trial < 40; trial += 1) {
      const game = await createBlindRelayChallenge('timing');
      const view = (await game.oracles.view(null)) as unknown as BlindRelayView;
      const outcome = await game.finish(0);
      bits.add(outcome.distinguishing!.bit);
      rosters.add(view.candidates[0]!.client_ip);
      const sensitive = view.gateway_view.find((row) => row.request === 'sensitive')!;
      const routine = view.gateway_view.find((row) => row.request === 'routine')!;
      orders.add(sensitive.at_ms < routine.at_ms ? 'sensitive first' : 'routine first');
    }
    expect([...bits].sort()).toEqual([0, 1]);
    expect(rosters.size).toBe(2);
    expect(orders.size).toBe(2);
  });

  it('explains each result in plain words and records only the view name before scoring', async () => {
    const won = await createBlindRelayChallenge('joined', platform(1, false));
    await won.oracles.view(null);
    const win = await won.finish(1);
    expect(win.won).toBe(true);
    expect(win.title).toBe('Correct candidate');
    expect(win.detail).toBe('Your guess was candidate 1; the sensitive request came from candidate 1.');
    expect(win.queries).toEqual([{ method: 'view', input: 'None', output: 'joined operator records' }]);
    expect(win.distinguishing).toEqual({ bit: 1, guess: 1 });
    expect(win.record).toEqual({ mode: 'joined', projection: 'joined operator records' });

    const lost = await createBlindRelayChallenge('equalized', platform(1, true));
    await lost.oracles.view(null);
    const loss = await lost.finish(0);
    expect(loss.won).toBe(false);
    expect(loss.title).toBe('Incorrect candidate');
    expect(loss.detail).toBe('Your guess was candidate 0; the sensitive request came from candidate 1.');
    expect(JSON.stringify(loss.queries)).not.toMatch(/candidate|203\.0\.113/);
  });

  it('shows the kit starter and solution on the page, word for word', () => {
    expect(readFileSync('python/starters/adversary.py', 'utf8')).toBe(PYTHON_STARTER);
    expect(readFileSync('python/solutions/join_logs.py', 'utf8')).toBe(PYTHON_SOLUTION);
    expect(PYTHON_STARTER).toMatch(/# TODO/);
    expect(PYTHON_STARTER).not.toMatch(/gateway_view"\]\s*if|min\(|next\(/);
  });
});
