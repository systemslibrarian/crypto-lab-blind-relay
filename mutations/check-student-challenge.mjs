/**
 * Tier A Challenge mutations. Each patch changes a real game condition or the
 * checker, must build to a different production bundle, and must fail its
 * named owning assertion. Mutants stay in an isolated temporary copy.
 */
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temporary = mkdtempSync(join(tmpdir(), 'blind-relay-challenge-mutations-'));
const C = 'src/challenge/blind-relay.ts';
const TESTS = ['src/challenge/blind-relay.test.ts'];
const digest = (text) => createHash('sha256').update(text).digest('hex');
const originals = Object.fromEntries([C].map((file) => [file, readFileSync(join(root, file), 'utf8')]));
const lockedRunner = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8')).packages[
  'node_modules/crypto-lab-hidden-bit'
];

const owners = {
  'inverted scorer': 'lets the known observer win each deliberately linked construction for both candidates and roster orders',
  'equalized view leaks the joined records': 'reproduces every shared browser/Python fixture',
  'size mode receives padded observations': 'uses unequal real request sizes only for the size construction and pads every control',
  'timing separation applied to the wrong modes': 'reproduces every shared browser/Python fixture',
  'hidden candidate fixed to zero': 'samples the hidden candidate and roster order from independent platform bytes',
  'candidate roster order fixed': 'samples the hidden candidate and roster order from independent platform bytes',
  'forgotten sticky failure': 'fails closed on malformed, repeated and post-game calls and wrong results',
  'game stays open after finish': 'fails closed on malformed, repeated and post-game calls and wrong results',
  'timing order fixed to sensitive first': 'samples which request the sparse clock sends first from its own platform byte',
  'projection ignores the timing order': 'reproduces every shared browser/Python fixture',
  'relay log keeps the sending order': 'keeps the hidden candidate out of the gateway records alone, and out of the relay records alone except by size',
  'result parser accepts booleans': 'fails closed on malformed, repeated and post-game calls and wrong results',
  'result titles swapped': 'explains each result in plain words and records only the view name before scoring',
  'transcript names the hidden candidate': 'explains each result in plain words and records only the view name before scoring',
};

const mutations = [
  ['inverted scorer', [[C, 'won: guess === bit,', 'won: guess !== bit,']]],
  [
    'equalized view leaks the joined records',
    [[C, "input.mode === 'joined'\n      ? [", "input.mode !== 'joined'\n      ? ["]],
  ],
  [
    'size mode receives padded observations',
    [[C, "platform.observe(mode === 'size' ? undefined : CHALLENGE_PAD_TO)", "platform.observe(mode !== 'size' ? undefined : CHALLENGE_PAD_TO)"]],
  ],
  [
    'timing separation applied to the wrong modes',
    [[C, "const separatedTiming = input.mode === 'timing';", "const separatedTiming = input.mode !== 'timing';"]],
  ],
  [
    'hidden candidate fixed to zero',
    [[C, 'const bit = (platform.randomByte() & 1) as 0 | 1;', 'const bit = (platform.randomByte() & 0) as 0 | 1;']],
  ],
  [
    'candidate roster order fixed',
    [[C, 'const candidateSwap = (platform.randomByte() & 1) === 1;', 'const candidateSwap = (platform.randomByte() & 0) === 1;']],
  ],
  ['forgotten sticky failure', [[C, 'if (failure) throw failure;', 'if (false) throw failure;']]],
  [
    'timing order fixed to sensitive first',
    [[C, 'routineFirst: (platform.randomByte() & 1) === 1,', 'routineFirst: (platform.randomByte() & 0) === 1,']],
  ],
  [
    'projection ignores the timing order',
    [[C, "const routineFirst = separatedTiming && input.routineFirst === true;", "const routineFirst = separatedTiming && input.routineFirst === undefined;"]],
  ],
  [
    'relay log keeps the sending order',
    [[C, 'return [...rows].sort((left, right) => left.client_ip.localeCompare(right.client_ip));', 'return [...rows];']],
  ],
  [
    'result parser accepts booleans',
    [[C, 'if (raw === 0 || raw === 1) return raw;', 'if (raw === 0 || raw === 1) return raw;\n  if (typeof raw === \'boolean\') return raw ? 1 : 0;']],
  ],
  [
    'result titles swapped',
    [[C, "title: guess === bit ? 'Correct candidate' : 'Incorrect candidate',", "title: guess === bit ? 'Incorrect candidate' : 'Correct candidate',"]],
  ],
  [
    'transcript names the hidden candidate',
    [[C, 'output: view.projection,', 'output: `${view.projection} (candidate ${bit})`,']],
  ],
  [
    'game stays open after finish',
    [[C, "if (closed) throw new Error('This game is already closed.');", "if (closed && failure) throw new Error('This game is already closed.');"]],
  ],
];

const evidence = {
  recordedAt: new Date().toISOString(),
  baselinePassed: 0,
  baselineBuildPassed: false,
  baselineBundle: undefined,
  validationCommand: 'npm run build',
  sources: Object.fromEntries(Object.entries(originals).map(([file, text]) => [file, digest(text)])),
  testsSha256: Object.fromEntries(TESTS.map((file) => [file, digest(readFileSync(join(root, file), 'utf8'))])),
  runnerSha256: digest(readFileSync(fileURLToPath(import.meta.url), 'utf8')),
  sharedRunner: { resolved: lockedRunner.resolved, integrity: lockedRunner.integrity },
  mutations: [],
  restoredPassed: 0,
  restored: false,
  allKilled: false,
};

function productionBundle() {
  const dist = join(temporary, 'dist');
  const files = [];
  const walk = (directory) => {
    for (const name of readdirSync(directory).sort()) {
      const absolute = join(directory, name);
      if (statSync(absolute).isDirectory()) walk(absolute);
      else if (!name.endsWith('.map')) files.push(absolute);
    }
  };
  walk(dist);
  const bundleHash = createHash('sha256');
  for (const file of files) {
    bundleHash.update(file.slice(dist.length + 1));
    bundleHash.update('\0');
    bundleHash.update(readFileSync(file));
    bundleHash.update('\0');
  }
  const entry = files.map((file) => file.slice(dist.length + 1)).find((file) => /^assets\/index-[A-Za-z0-9_-]+\.js$/.test(file));
  if (!entry) throw new Error('Production build has no index-<hash>.js entry.');
  return { sha256: bundleHash.digest('hex'), entry, files: files.map((file) => file.slice(dist.length + 1)) };
}

function requireBuild(label) {
  const result = spawnSync('npm', ['run', 'build'], {
    cwd: temporary,
    encoding: 'utf8',
    timeout: 300_000,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error || result.status !== 0) {
    throw new Error(`${label} did not typecheck and build: ${result.error ?? result.stdout + result.stderr}`);
  }
  return productionBundle();
}

function runTests() {
  const reportPath = join(temporary, 'mutation-test-report.json');
  rmSync(reportPath, { force: true });
  const result = spawnSync(
    process.execPath,
    [
      join(root, 'node_modules/vitest/vitest.mjs'),
      'run',
      ...TESTS,
      '--reporter=json',
      `--outputFile=${reportPath}`,
      '--maxWorkers=2',
    ],
    { cwd: temporary, encoding: 'utf8', timeout: 600_000, maxBuffer: 16 * 1024 * 1024 },
  );
  if (result.error) throw result.error;
  let report;
  try {
    report = JSON.parse(readFileSync(reportPath, 'utf8'));
  } catch {
    throw new Error(`Vitest did not return a test report: ${result.stderr}\n${result.stdout.slice(-1500)}`);
  }
  const failedAssertions = report.testResults.flatMap((file) =>
    file.assertionResults
      .filter((test) => test.status === 'failed')
      .map((test) => ({ name: test.fullName, messages: test.failureMessages })),
  );
  return { code: result.status, report, failedAssertions };
}

const restoreAll = () => {
  for (const [file, text] of Object.entries(originals)) writeFileSync(join(temporary, file), text);
};
const SKIP = new Set(['node_modules', '.git', 'dist', 'test-results', 'playwright-report', 'hub']);

try {
  cpSync(root, temporary, {
    recursive: true,
    filter: (src) => !SKIP.has(src.slice(root.length + 1).split(/[\\/]/)[0]),
  });
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');
  mkdirSync(join(temporary, 'hub'), { recursive: true });
  symlinkSync(resolve(root, '../crypto-lab-hpke-envelope'), join(temporary, 'hub/crypto-lab-hpke-envelope'), 'dir');
  evidence.baselineBundle = requireBuild('Baseline');
  evidence.baselineBuildPassed = true;
  const baseline = runTests();
  if (baseline.code !== 0 || baseline.report.numPassedTests < 1) throw new Error('Baseline tests must pass before checking mutations.');
  evidence.baselinePassed = baseline.report.numPassedTests;
  console.info(`Baseline: ${baseline.report.numPassedTests} tests passed.`);
  for (const [name, edits] of mutations) {
    restoreAll();
    for (const [file, before, after] of edits) {
      const current = readFileSync(join(temporary, file), 'utf8');
      if (current.split(before).length !== 2) throw new Error(`Mutation anchor must occur exactly once: ${name}`);
      writeFileSync(join(temporary, file), current.replace(before, after));
    }
    const mutatedBundle = requireBuild(`Mutation ${name}`);
    if (mutatedBundle.sha256 === evidence.baselineBundle.sha256) throw new Error(`Mutation did not change the production bundle: ${name}`);
    const result = runTests();
    if (result.code === 0) throw new Error(`SURVIVED: ${name}`);
    const owner = result.failedAssertions.find((test) => test.name.endsWith(owners[name]));
    if (!owner || !owner.messages.some((message) => /AssertionError|promise resolved .*instead of rejecting|expected .* to (throw|be|equal)/s.test(message))) {
      throw new Error(`Mutation ${name} did not fail its named owning assertion (${owners[name]}); failures were: ${result.failedAssertions.map((test) => test.name).join(' | ')}`);
    }
    evidence.mutations.push({
      name,
      owner: owner.name,
      failureMessages: owner.messages.map((message) => message.slice(0, 600)),
      otherFailures: result.failedAssertions.filter((test) => test !== owner).map((test) => test.name),
      typecheckPassed: true,
      buildPassed: true,
      bundle: mutatedBundle,
      bundleChanged: true,
      mutatedSha256: Object.fromEntries(edits.map(([file]) => [file, digest(readFileSync(join(temporary, file), 'utf8'))])),
      killed: true,
    });
    console.info(`KILLED: ${name} (${owner.name}).`);
  }
  restoreAll();
  const restoredBundle = requireBuild('Restoration');
  const restored = runTests();
  evidence.restoredPassed = restored.report.numPassedTests;
  evidence.restored =
    restored.code === 0 &&
    evidence.restoredPassed === evidence.baselinePassed &&
    restoredBundle.sha256 === evidence.baselineBundle.sha256 &&
    Object.entries(originals).every(
      ([file, text]) =>
        digest(readFileSync(join(temporary, file), 'utf8')) === digest(text) &&
        digest(readFileSync(join(root, file), 'utf8')) === digest(text),
    );
  evidence.restoredBundle = restoredBundle;
  if (!evidence.restored) throw new Error('The restored tests or original source integrity check failed.');
  evidence.allKilled = evidence.mutations.length === mutations.length;
  console.info(`All ${mutations.length} mutations were detected; restored source passes ${evidence.restoredPassed} tests.`);
} finally {
  mkdirSync(join(root, 'docs/evidence'), { recursive: true });
  mkdirSync(join(root, 'test-results'), { recursive: true });
  const serializedEvidence = JSON.stringify(evidence, null, 2) + '\n';
  writeFileSync(join(root, 'docs/evidence/student-challenge-mutations.json'), serializedEvidence);
  writeFileSync(join(root, 'test-results/student-challenge-mutations.json'), serializedEvidence);
  rmSync(temporary, { recursive: true, force: true });
}

