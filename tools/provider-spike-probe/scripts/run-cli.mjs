import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.resolve(__dirname, '..');
const entryFile = path.join(pkgDir, 'src', 'cli.ts');
const outFile = path.join(pkgDir, 'dist', 'cli.mjs');

await build({
  entryPoints: [entryFile],
  bundle: true,
  platform: 'node',
  format: 'esm',
  outfile: outFile,
});

const rawArgs = process.argv.slice(2);
const cliArgs = rawArgs[0] === '--' ? rawArgs.slice(1) : rawArgs;
const invokeCwd = process.env.INIT_CWD || process.cwd();

const runRes = spawnSync(process.execPath, [outFile, ...cliArgs], {
  cwd: invokeCwd,
  stdio: 'inherit',
});

process.exit(runRes.status ?? 1);
