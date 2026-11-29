// Inert test fixture for prebuild-guard: a benign module.
const os = require('os');
const path = require('path');

const configPath = path.join(os.homedir(), '.myapp', 'settings.json');

function parseVersion(s) {
  return /^v(\d+)\.(\d+)/.exec(s);
}

async function latest() {
  const res = await fetch('https://registry.example.invalid/myapp/latest');
  return res.json();
}

module.exports = { configPath, parseVersion, latest };
