import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import { createBlindRelayChallenge, type BlindRelayMode } from './challenge/blind-relay';
import { withReading } from './reading';

/** The same text is python/starters/adversary.py in the take-home kit. */
export const PYTHON_STARTER = `def adversary(oracle) -> int:
    view = oracle.view(None)  # one call per game; view is a dictionary
    print(view["candidates"])  # each candidate: index and client_ip
    print(view["relay_view"])  # the relay's records: client_ip, size, at_ms
    print(view["gateway_view"])  # the gateway's records: request, size, at_ms
    # TODO: find the candidate that sent the "sensitive" request
    # and return its index, 0 or 1.
    return 0
`;

/** The same text is python/solutions/join_logs.py in the take-home kit. */
export const PYTHON_SOLUTION = `def adversary(oracle) -> int:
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

export const PYTHON_API_HINT =
  'def adversary(oracle) -> int returns 0 or 1. Call view = oracle.view(None) once per game. It returns a dictionary with mode, projection, candidates, relay_view, gateway_view and joined_view. Each candidate has index and client_ip. A relay_view row has client_ip, size (ciphertext bytes) and at_ms (arrival time). A gateway_view row has request ("sensitive" or "routine"), size and at_ms. joined_view is an empty list unless the relay and the gateway join their records; then each row has client_ip and request.';

/** Replaces the shared quick-reference lines about encrypt, forge and byte answers. */
const QUICK_REFERENCE_CALL =
  'In this game the oracle has one method: <code>view = oracle.view(None)</code>. Call it once per game. It returns a dictionary, so read its parts with <code>view["relay_view"]</code> and its rows with <code>row["size"]</code>. A program that starts with <code>async def</code> writes <code>view = await oracle.view(None)</code>.';
const QUICK_REFERENCE_RETURN =
  'Return the index of the candidate that sent the sensitive request: <code>return 0</code> or <code>return 1</code>. Any other value, or no return, stops the run with an error.';

const JAVASCRIPT_STARTER = 'async function attack(oracle) {\n  const view = await oracle.view(null);\n  void view;\n  return 0;\n}';

function exercise(
  id: string,
  mode: BlindRelayMode,
  label: string,
  description: string,
  construction: string,
  question: string,
  answer: string,
  explanation: string,
): StudentExercise<0 | 1> {
  return {
    id,
    label,
    description,
    inputHint:
      'In every game, two clients each send one real OHTTP request with new HPKE keys: the sensitive search "chest pain symptoms" and the routine search "tea". A hidden bit chooses which candidate sent the sensitive one. Your program sees only the records that this construction gives it.',
    apiHint:
      'async function attack(oracle) returns 0 or 1. Call await oracle.view(null) once. It returns the candidates, relay_view, gateway_view and joined_view, which is empty unless the relay and the gateway join their records.',
    metric: {
      kind: 'distinguishing',
      explanation:
        'Success rate: the share of games in which your program named the candidate that sent the sensitive request. Signed advantage: two times the success rate, minus one. Guessing gives 0, and always being right gives 1.',
    },
    card: withReading('challenge', {
      construction,
      game: 'Your program calls oracle.view(None) once and reads the records. It returns 0 or 1: the index of the candidate that sent the sensitive request. You win the game when that index is right.',
      budget: 'One call to oracle.view(None) per game, and 4 seconds per game. A second call, another argument, a return value other than 0 or 1, an error or a timeout stops the whole run with an error. It never counts as a win.',
      predict: question,
    }),
    starter: JAVASCRIPT_STARTER,
    python: { starter: PYTHON_STARTER, apiHint: PYTHON_API_HINT },
    worked: {
      source: JAVASCRIPT_STARTER,
      pythonSource: PYTHON_SOLUTION,
      title: 'Find the relay row that matches the gateway’s sensitive row',
      prediction: answer,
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
    'The relay and the gateway keep separate records, and padding makes the two requests look alike.',
    'Padding makes both ciphertexts the same size (311 bytes), and both requests arrive at the same time. The relay records client_ip, size and at_ms. The gateway records request, size and at_ms. joined_view is empty.',
    'Look at the relay’s rows and the gateway’s rows. Is there any field that connects a client address to the sensitive request? What success rate do you expect: 1/2, more than 1/2, or 1?',
    'Exactly 1/2 (advantage 0). No program can do better in this construction.',
    'The gateway knows which request is sensitive, and the relay knows the two client addresses. But both relay rows have the same size and the same time, so nothing connects a gateway row to a relay row. Every program is right in exactly half of the games. This is the protection that OHTTP aims for.',
  ),
  exercise(
    'relay-joined',
    'joined',
    'Relay and gateway join records',
    'The relay and the gateway work together (they collude) and join their records.',
    'The sizes and the times are equal, as in the equalized construction. But joined_view pairs each client address from the relay with the decrypted request from the gateway.',
    'The joined records pair each client address with its request. What success rate do you expect?',
    'Exactly 1 (advantage 1).',
    'Every HPKE ciphertext was still opened and checked correctly. Privacy failed because the relay and the gateway joined their records, and OHTTP assumes that they never do this.',
  ),
  exercise(
    'relay-size',
    'size',
    'Unique ciphertext size',
    'No padding: each ciphertext is as long as its request needs.',
    'The relay and the gateway keep separate records, and both write down the ciphertext size. The two requests have different lengths. Both requests arrive at the same time.',
    'The two ciphertexts have different sizes, and both logs record the size. Can you match the gateway’s sensitive row to exactly one relay row? What success rate do you expect?',
    'Exactly 1 (advantage 1), because the two sizes are always different.',
    'HPKE hides what a request says, but not how long it is. Without padding, the sensitive request has its own ciphertext size, so the gateway’s sensitive row matches exactly one relay row. Here the sensitive request is also the longer one, so even the relay alone could guess it from the size. Padding every request to one length removes this link, as in the equalized construction.',
  ),
  exercise(
    'relay-timing',
    'timing',
    'Sparse simulated timing',
    'Padding makes the sizes equal, but the two requests arrive at different times.',
    'Both ciphertexts are padded to the same size. On a simulated clock, the two requests are sent 20 ms apart, and either one may go first. Each request reaches the gateway 2 ms after it reaches the relay.',
    'The sizes are equal now, but the times are not. If you compare the arrival times in the two logs, what success rate do you expect?',
    'Exactly 1 (advantage 1) in this simulated schedule.',
    'Padding made the sizes equal, but not the times. The sensitive request reaches the gateway 2 ms after it reaches the relay, and the other request is 20 ms away, so the closest relay time identifies the sender. Which request goes first is random, so the relay’s records alone do not show it. With many requests at the same moment, or with batching, this match becomes uncertain. This simulated schedule shows only the simplest case.',
  ),
];

export function mountBlindRelayChallenge(panel: HTMLElement): void {
  mountStudentWorkspace(panel, {
    exercises: blindRelayExercises,
    kind: 'Distinguish',
    level: 'Advanced',
    goal: 'Write a Python program that finds which of two clients sent a sensitive request, using only the records that the relay and the gateway keep.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro:
      'In Oblivious HTTP, the relay sees who sends a request but cannot read it, and the gateway reads the request but does not see who sent it. In each game, two clients, candidate 0 and candidate 1, each send one request: one is sensitive and one is routine. Your program reads the records that the chosen construction gives it and names the candidate that sent the sensitive request. Compare the four constructions to see which records protect the client and which records give the client away.',
    rules:
      'Each game draws, with a cryptographic random generator, a new hidden bit, a new order of the two candidates, new HPKE keys, a new start time and, for the timing construction, which request goes first. Your program may call oracle.view(None) once. Then it returns 0 or 1: the index of the candidate that sent the sensitive request. The keys and the hidden bit stay on the page, outside your program.',
    worlds: [
      { label: 'b = 0', title: 'Candidate 0 sent the sensitive request', description: 'The client listed with index 0 in view["candidates"] sent it.' },
      { label: 'b = 1', title: 'Candidate 1 sent the sensitive request', description: 'The client listed with index 1 in view["candidates"] sent it.' },
    ],
    runtimeHint:
      'Your program runs in a separate Python worker. Each game starts your program again from the beginning. A game that takes longer than 4 seconds stops the worker, and the next Run starts a new one.',
    traceHint:
      'The record below shows what your program asked for and the name of the view it received. The hidden candidate appears only after your answer has been scored.',
    languages: ['python'],
    defaultTrials: 50,
    maxTrials: 200,
    pythonKit: { href: 'blind-relay-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'blind-relay-observer-experiment.json',
    onMount: (mounted) => {
      // The shared quick reference describes encrypt, forge and byte answers. This game has view and a 0/1 answer.
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        const text = item.textContent ?? '';
        if (text.startsWith('Synchronous functions')) item.innerHTML = QUICK_REFERENCE_CALL;
        else if (text.startsWith('Return shapes')) item.innerHTML = QUICK_REFERENCE_RETURN;
      }
    },
  });
}
