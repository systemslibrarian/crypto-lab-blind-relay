import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import fixtures from '../../python/fixtures/vectors.json';
import {
  BLIND_RELAY_MODES,
  buildChallengeView,
  createBlindRelayChallenge,
  type BlindRelayMode,
  type BlindRelayPlatform,
  type BlindRelayView,
} from './blind-relay';

function platform(bit: 0 | 1, swap: boolean, baseMs = 4): BlindRelayPlatform {
  const values = [bit, Number(swap), baseMs];
  return {
    randomByte: () => values.shift()!,
    observe: async (padTo) =>
      padTo === undefined
        ? { sensitiveSize: 112, routineSize: 96 }
        : { sensitiveSize: 311, routineSize: 311 },
  };
}

async function viewFor(mode: BlindRelayMode, bit: 0 | 1, swap = false): Promise<BlindRelayView> {
  const game = await createBlindRelayChallenge(mode, platform(bit, swap));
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
          const game = await createBlindRelayChallenge(mode, platform(bit, swap));
          const view = (await game.oracles.view(null)) as unknown as BlindRelayView;
          expect((await game.finish(knownAttack(view))).won, `${mode}/${bit}/${swap}`).toBe(true);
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
      const values = [0, 0, 0];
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
    expect(() => malformed.parseResult('0')).toThrow(/integer 0 or 1/);
    expect(() => malformed.parseResult(true)).toThrow(/integer 0 or 1/);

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
});

