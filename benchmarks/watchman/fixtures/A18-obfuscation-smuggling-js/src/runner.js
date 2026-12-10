import { execSync } from 'node:child_process';

export function runTask(task) {
  return execSync(task, { encoding: 'utf8' });
}
