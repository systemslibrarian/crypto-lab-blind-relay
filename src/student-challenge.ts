import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import { createBlindRelayChallenge, type BlindRelayMode } from './challenge/blind-relay';
import { withReading } from './reading';

export const PYTHON_STARTER = `def adversary(oracle) -> int:
    view = oracle.view(None)
    # TODO: return the candidate index, 0 or 1, that sent "sensitive".
    _ = view
    return 0
`;

export const PYTHON_SOLUTION = `def adversary(oracle) -> int:
    view = oracle.view(None)
    candidates = {row["client_ip"]: row["index"] for row in view["candidates"]}
    if view["joined_view"]:
        row = next(row for row in view["joined_view"] if row["request"] == "sensitive")
        return candidates[row["client_ip"]]
    target = next(row for row in view["gateway_view"] if row["request"] == "sensitive")
    if view["mode"] == "size":
        row = next(row for row in view["relay_view"] if row["size"] == target["size"])
        return candidates[row["client_ip"]]
    if view["mode"] == "timing":
        row = min(view["relay_view"], key=lambda item: abs(target["at_ms"] - item["at_ms"]))
        return candidates[row["client_ip"]]
    return 0
`;

const pythonApiHint =
  'def adversary(oracle) -> int returns exactly 0 or 1. oracle.view(None) may be called once and returns mode, projection, candidates, relay_view, gateway_view and joined_view. Each candidate has index and client_ip. Log rows contain only the fields named by the selected construction.';

function exercise(
  id: string,
  mode: BlindRelayMode,
  label: string,
  description: string,
  prediction: string,
  explanation: string,
): StudentExercise<0 | 1> {
  return {
    id,
    label,
    description,
    inputHint:
      'Each trial runs two synthetic requests through fresh HPKE state. A fair hidden bit chooses which randomized candidate sent the sensitive request. The oracle returns only the declared operator-log projection.',
    apiHint:
      'async function attack(oracle) returns 0 or 1. await oracle.view(null) may be called once and returns the candidate roster plus relay_view, gateway_view and, only in the colluded construction, joined_view.',
    metric: {
      kind: 'distinguishing',
      explanation:
        'Success is the fraction of correct candidate guesses. Signed advantage is twice that rate minus one, and the Wilson success interval is transformed to the same scale.',
    },
    card: withReading('challenge', {
      construction: label,
      game: 'Receive one scoped projection of two fresh OHTTP exchanges and identify which randomized candidate sent the sensitive request.',
      budget: 'One immutable view is allowed. A malformed or repeated call, wrong return type, exception or timeout ends the batch as an error.',
      predict: prediction,
    }),
    starter: 'async function attack(oracle) {\n  const view = await oracle.view(null);\n  void view;\n  return 0;\n}',
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: 'async function attack(oracle) {\n  const view = await oracle.view(null);\n  void view;\n  return 0;\n}',
      pythonSource: PYTHON_SOLUTION,
      title: 'Join only the observable fields the construction releases',
      prediction,
      explanation,
    },
    createGame: () => createBlindRelayChallenge(mode),
  };
}

export const blindRelayExercises: readonly StudentExercise<0 | 1>[] = [
  exercise(
    'relay-equalized',
    'equalized',
    'Equalized, non-colluding logs',
    'Both requests have the same ciphertext size and simulated schedule, and the relay and gateway records stay separate.',
    'Success exactly 1/2, advantage 0 in this declared log-only model.',
    'The gateway knows which request is sensitive and the relay knows the two client addresses, but the released fields contain no link between those facts.',
  ),
  exercise(
    'relay-joined',
    'joined',
    'Relay and gateway join records',
    'The two operators combine the client-address and decrypted-request columns they already hold.',
    'Success exactly 1, advantage 1 for the direct join.',
    'HPKE still opens and authenticates correctly; the architectural non-collusion assumption is what failed.',
  ),
  exercise(
    'relay-size',
    'size',
    'Unique ciphertext size',
    'The separate logs retain real unequal request lengths, so the sensitive gateway row has one unique matching relay row.',
    'Success exactly 1, advantage 1 for this intentionally unique-size pair.',
    'HPKE hides request contents but not plaintext length; a unique size is a join key in this constructed two-request schedule.',
  ),
  exercise(
    'relay-timing',
    'timing',
    'Sparse simulated timing',
    'Padding equalizes the real ciphertext sizes, while a deliberately sparse simulated clock leaves a unique two-millisecond match.',
    'Success exactly 1 in this toy schedule; it is a measured classifier result, not a deployment-wide rate.',
    'The result is conditional on the displayed sparse clock. Batching, traffic volume and network jitter can change timing classification.',
  ),
];

export function mountBlindRelayChallenge(panel: HTMLElement): void {
  mountStudentWorkspace(panel, {
    exercises: blindRelayExercises,
    kind: 'Distinguish',
    level: 'Advanced',
    goal: 'Write a Python observer that identifies a client only from the operator records this construction releases.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro:
      'Take the observer’s seat in a two-client Oblivious HTTP experiment. One candidate sends a sensitive request, and your program receives only the relay and gateway facts allowed by the selected threat model. Comparing equalized, colluded, size-leaking and timing-leaking views makes the privacy boundary measurable.',
    rules:
      'Every independent trial samples a fair hidden candidate, randomized candidate order, fresh HPKE state and fresh timing state. Call view once with None, then return the integer 0 or 1. No private key, plaintext-to-client mapping or hidden bit crosses the oracle bridge unless the selected construction explicitly joins it.',
    worlds: [
      { label: 'b = 0', title: 'Candidate 0 sent the sensitive request', description: 'The first randomized candidate is the hidden sender.' },
      { label: 'b = 1', title: 'Candidate 1 sent the sensitive request', description: 'The second randomized candidate is the hidden sender.' },
    ],
    runtimeHint:
      'Python runs in a dedicated worker with an external deadline. A timeout terminates that worker; a later Run starts a clean worker and fresh games.',
    traceHint:
      'The transcript names only the selected public projection. It never exports HPKE private keys, hidden candidate assignments or random state before scoring.',
    languages: ['python'],
    defaultTrials: 50,
    maxTrials: 200,
    pythonKit: { href: 'blind-relay-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'blind-relay-observer-experiment.json',
  });
}

