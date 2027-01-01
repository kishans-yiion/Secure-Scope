import path from 'node:path';

export const scannerConfig = {
  scannerDir: path.resolve(process.cwd(), '../scanner'),
  pythonCommand: process.env.SECURESCOPE_PYTHON || 'python',
  defaultTimeoutMs: Number(process.env.SECURESCOPE_SCAN_TIMEOUT_MS || 300000),
  maxRequestsPerMin: 30,
};
