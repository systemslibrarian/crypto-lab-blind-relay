import { AEAD_AES_128_GCM } from '@hub/hpke/consts';
import { generateKeyPair } from '@hub/hpke/dhkem';
import type { StudentGame, StudentQuery, WireValue } from 'crypto-lab-hidden-bit/experiments';
import { runExchange } from '../relay/exchange';

export type BlindRelayMode = 'equalized' | 'joined' | 'size' | 'timing';

export const BLIND_RELAY_MODES: readonly BlindRelayMode[] = ['equalized', 'joined', 'size', 'timing'];
export const CHALLENGE_PAD_TO = 256;

const CLIENT_IPS = ['203.0.113.7', '203.0.113.21'] as const;
const SENSITIVE_QUERY = 'chest pain symptoms';
const ROUTINE_QUERY = 'tea';

export interface ViewInput {
  readonly mode: BlindRelayMode;
  readonly bit: 0 | 1;
  readonly candidateSwap: boolean;
  readonly sensitiveSize: number;
  readonly routineSize: number;
  readonly baseMs: number;
  /**
   * Sparse-timing construction only: the routine request is sent 20 ms before
   * the sensitive one instead of 20 ms after it. A fresh random bit chooses
   * this in every game, so the relay's records alone say nothing about which
   * client sent the sensitive request; only the 2 ms match with the gateway does.
   */
  readonly routineFirst?: boolean;
}

export interface BlindRelayView {
  readonly mode: BlindRelayMode;
  readonly projection: string;
  readonly candidates: readonly { readonly index: 0 | 1; readonly client_ip: string }[];
  readonly relay_view: readonly { readonly client_ip: string; readonly size: number; readonly at_ms: number }[];
  readonly gateway_view: readonly { readonly request: 'routine' | 'sensitive'; readonly size: number; readonly at_ms: number }[];
  readonly joined_view: readonly { readonly client_ip: string; readonly request: 'routine' | 'sensitive' }[];
}

function sortedRelay(
  rows: readonly { readonly client_ip: string; readonly size: number; readonly at_ms: number }[],
): BlindRelayView['relay_view'] {
  return [...rows].sort((left, right) => left.client_ip.localeCompare(right.client_ip));
}

/** Pure projection used by both production games and independent fixtures. */
export function buildChallengeView(input: ViewInput): BlindRelayView {
  if (!BLIND_RELAY_MODES.includes(input.mode)) throw new TypeError('Unknown construction.');
  if (input.bit !== 0 && input.bit !== 1) throw new TypeError('The hidden candidate must be 0 or 1.');
  if (!Number.isSafeInteger(input.sensitiveSize) || !Number.isSafeInteger(input.routineSize)) {
    throw new TypeError('Ciphertext sizes must be whole numbers.');
  }
  const ips = input.candidateSwap ? [CLIENT_IPS[1], CLIENT_IPS[0]] : [...CLIENT_IPS];
  const sensitiveIp = ips[input.bit]!;
  const routineIp = ips[1 - input.bit]!;
  const separatedTiming = input.mode === 'timing';
  const routineFirst = separatedTiming && input.routineFirst === true;
  const sensitiveAt = input.baseMs + (separatedTiming && routineFirst ? 20 : 0);
  const routineAt = input.baseMs + (separatedTiming && !routineFirst ? 20 : 0);
  const relayView = sortedRelay([
    { client_ip: sensitiveIp, size: input.sensitiveSize, at_ms: sensitiveAt },
    { client_ip: routineIp, size: input.routineSize, at_ms: routineAt },
  ]);
  const gatewayView = [
    { request: 'routine' as const, size: input.routineSize, at_ms: routineAt + 2 },
    { request: 'sensitive' as const, size: input.sensitiveSize, at_ms: sensitiveAt + 2 },
  ];
  const joinedView =
    input.mode === 'joined'
      ? [
          { client_ip: routineIp, request: 'routine' as const },
          { client_ip: sensitiveIp, request: 'sensitive' as const },
        ]
      : [];
  const projection =
    input.mode === 'joined'
      ? 'joined operator records'
      : input.mode === 'size'
        ? 'separate logs with ciphertext sizes'
        : input.mode === 'timing'
          ? 'separate equal-size logs with a sparse simulated clock'
          : 'separate equal-size, equal-schedule logs';
  return {
    mode: input.mode,
    projection,
    candidates: [
      { index: 0, client_ip: ips[0]! },
      { index: 1, client_ip: ips[1]! },
    ],
    relay_view: relayView,
    gateway_view: gatewayView,
    joined_view: joinedView,
  };
}

interface ObservationSizes {
  readonly sensitiveSize: number;
  readonly routineSize: number;
}

export interface BlindRelayPlatform {
  randomByte(): number;
  observe(padTo?: number): Promise<ObservationSizes>;
}

const webPlatform: BlindRelayPlatform = {
  randomByte: () => crypto.getRandomValues(new Uint8Array(1))[0]!,
  async observe(padTo) {
    const gatewayKeys = generateKeyPair();
    const exchange = (query: string) =>
      runExchange(
        {
          method: 'GET',
          authority: 'api.example.com',
          path: `/search?q=${encodeURIComponent(query).replace(/%20/g, '+')}`,
          headers: [],
          content: new Uint8Array(0),
          aeadId: AEAD_AES_128_GCM,
          ...(padTo === undefined ? {} : { padTo }),
        },
        { gatewayKeys },
      );
    const [sensitive, routine] = await Promise.all([exchange(SENSITIVE_QUERY), exchange(ROUTINE_QUERY)]);
    return {
      sensitiveSize: sensitive.encRequest.encapsulated.length,
      routineSize: routine.encRequest.encapsulated.length,
    };
  },
};

function readGuess(raw: unknown): 0 | 1 {
  if (raw === 0 || raw === 1) return raw;
  throw new TypeError('adversary(oracle) must return the integer 0 or 1.');
}

export async function createBlindRelayChallenge(
  mode: BlindRelayMode,
  platform: BlindRelayPlatform = webPlatform,
): Promise<StudentGame<0 | 1>> {
  if (!BLIND_RELAY_MODES.includes(mode)) throw new TypeError('Unknown construction.');
  const bit = (platform.randomByte() & 1) as 0 | 1;
  const candidateSwap = (platform.randomByte() & 1) === 1;
  const sizes = await platform.observe(mode === 'size' ? undefined : CHALLENGE_PAD_TO);
  if (mode !== 'size' && sizes.sensitiveSize !== sizes.routineSize) {
    throw new Error('The equalized construction produced unequal ciphertext sizes.');
  }
  if (mode === 'size' && sizes.sensitiveSize === sizes.routineSize) {
    throw new Error('The unique-size construction did not produce a distinguishing size.');
  }
  const view = buildChallengeView({
    mode,
    bit,
    candidateSwap,
    sensitiveSize: sizes.sensitiveSize,
    routineSize: sizes.routineSize,
    baseMs: platform.randomByte() % 32,
    routineFirst: (platform.randomByte() & 1) === 1,
  });
  const transcript: StudentQuery[] = [];
  let viewed = false;
  let closed = false;
  let failure: Error | undefined;
  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error('This game is already closed.');
  };
  return {
    oracles: Object.freeze({
      view: async (argument: unknown) => {
        checkOpen();
        if (argument !== null) return fail(new TypeError('Call view(None).'));
        if (viewed) return fail(new Error('This game allows one view(None) call.'));
        viewed = true;
        transcript.push({
          method: 'view',
          input: 'None',
          output: view.projection,
        });
        return structuredClone(view) as unknown as WireValue;
      },
    }),
    parseResult: readGuess,
    finish: (answer: 0 | 1) => {
      checkOpen();
      const guess = readGuess(answer);
      closed = true;
      return {
        won: guess === bit,
        title: guess === bit ? 'Correct candidate' : 'Incorrect candidate',
        detail: `Your guess was candidate ${guess}; the sensitive request came from candidate ${bit}.`,
        queries: transcript.map((entry) => ({ ...entry })),
        distinguishing: { bit, guess },
        record: { mode, projection: view.projection },
      };
    },
    dispose: () => {
      closed = true;
    },
  };
}

