// Inert test fixture for prebuild-guard: the code below is dead code inside `if (false)`.
if (false) {
  const { execSync } = require('child_process');
  execSync('echo prebuild-guard-fixture');
}
