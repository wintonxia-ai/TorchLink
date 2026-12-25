import fs from 'node:fs';
import path from 'node:path';

const FORBIDDEN_PATTERNS = [
  '演练场景',
  '原型演练场景',
  '切换演练场景',
  'setScenario',
  'getAvailableScenarios',
  '模拟服务商回执超时',
  '模拟核验服务失联',
  'simulateUnreachable',
  'simulateOutcomeUnknown',
  'MockDataAdapter',
  // provider-spike-probe isolation guards
  'provider-spike-probe',
  'PROBE_ALLOWED_RECIPIENTS',
  'forged-probe.invalid',
  'redactSecrets',
  'local_harness',
  'rt1_revocation_active_sessions',
  'privateDetailLeakHitCount',
  'LIVE_PROBED',
  // apps/bff & Stalwart kernel isolation guards
  'apps/bff',
  '@torchlink/bff',
  'StalwartKernelAdapter',
  'InMemoryStalwartAdapter',
  'stalwart',
  'fastify',
  'pg-store',
  'in-memory-store',
  // V2.14 generic enterprise mail guard: no hardcoded vertical demo business tags in prod bundles
  '储能变流器询价',
  'tag-pcs',
];

const targetBundleDirs = [
  {
    label: 'apps/standalone-shell/dist/assets',
    dir: path.resolve(process.cwd(), 'apps/standalone-shell/dist/assets'),
  },
  {
    label: 'packages/torchling-mount/dist',
    dir: path.resolve(process.cwd(), 'packages/torchling-mount/dist'),
  },
];

let totalFiles = 0;
let totalHits = 0;
for (const target of targetBundleDirs) {
  if (!fs.existsSync(target.dir)) {
    console.error(`[verify-prod-bundle] Missing ${target.dir}. Run "pnpm build:prod" first.`);
    process.exit(1);
  }
  const jsFiles = fs.readdirSync(target.dir).filter((f) => f.endsWith('.js'));
  if (jsFiles.length === 0) {
    console.error(`[verify-prod-bundle] No JS bundle found in ${target.label}.`);
    process.exit(1);
  }
  totalFiles += jsFiles.length;
  for (const file of jsFiles) {
    const contentLower = fs.readFileSync(path.join(target.dir, file), 'utf8').toLowerCase();
    for (const term of FORBIDDEN_PATTERNS) {
      const matches = contentLower.split(term.toLowerCase()).length - 1;
      if (matches > 0) {
        console.error(
          `[verify-prod-bundle] FAIL: "${term}" (case-insensitive) appeared ${matches} time(s) in ${target.label}/${file}`,
        );
        totalHits += matches;
      }
    }
  }
}

if (totalHits > 0) {
  process.exit(1);
}

console.log(
  `[verify-prod-bundle] PASS: 0 forbidden mock/fault/probe/backend/demo-tag strings (case-insensitive) across ${totalFiles} production bundle file(s) (${FORBIDDEN_PATTERNS.length} patterns checked).`,
);
