import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const serverPath = path.join(__dirname, 'server.mjs');
const [major, minor] = process.versions.node.split('.').map((n) => Number(n) || 0);
const supportsSystemCa = major > 22 || (major === 22 && minor >= 15);

const childArgs = supportsSystemCa
  ? ['--use-system-ca', serverPath, ...process.argv.slice(2)]
  : [serverPath, ...process.argv.slice(2)];

const child = spawn(process.execPath, childArgs, {
  stdio: 'inherit',
  windowsHide: true,
});

child.on('exit', (code, signal) => {
  if (signal) {
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code ?? 0);
});

child.on('error', (err) => {
  process.stderr.write(`[mapmyapp-control-plane] Failed to start server: ${err.message}\n`);
  process.exit(1);
});
