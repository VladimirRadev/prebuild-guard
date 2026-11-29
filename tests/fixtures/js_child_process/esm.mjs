// Inert test fixture for prebuild-guard: the import has no side effects and the call is dead code.
import { spawn } from 'node:child_process';
if (false) {
  spawn('echo', ['prebuild-guard-fixture']);
}
