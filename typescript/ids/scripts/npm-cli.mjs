import { execFileSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';

// Use the npm installed with the Node runtime selected by CI.
const npmCli = resolve(dirname(process.execPath), '../lib/node_modules/npm/bin/npm-cli.js');

export function runNpm(args, options) {
  return execFileSync(process.execPath, [npmCli, ...args], options);
}
