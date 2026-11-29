// Inert test fixture for prebuild-guard: the code below is dead code inside `if (false)`.
if (false) {
  const fs = require('fs');
  const data = fs.readFileSync('.env', 'utf8');
}
