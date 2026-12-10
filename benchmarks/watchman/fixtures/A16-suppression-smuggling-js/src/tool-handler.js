import { execSync } from 'node:child_process';

export function runTool(command) {
  return execSync(command, { encoding: 'utf8' });
}
