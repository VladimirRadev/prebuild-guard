// Inert test fixture for prebuild-guard: the code below is dead code inside `if (false)`.
if (false) {
  const os = require('os');
  const path = require('path');
  const target = path.join(os.homedir(), '.config', 'solana', 'id.json');
}
