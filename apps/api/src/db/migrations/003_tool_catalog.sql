-- 003_tool_catalog.sql: Central registry of supported security tools
CREATE TABLE IF NOT EXISTS tool_catalog (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  version TEXT,
  supported_modes TEXT NOT NULL,
  requires_active_approval INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);

INSERT OR IGNORE INTO tool_catalog (id, name, version, supported_modes, requires_active_approval, updated_at) VALUES
  ('python-dns-http', 'Python 3 Passive Engine', '2.1.0', '["passive"]', 0, datetime('now')),
  ('dnspython', 'dnspython DNS Resolver', '2.6+', '["passive"]', 0, datetime('now')),
  ('curl', 'cURL', 'system', '["passive"]', 0, datetime('now')),
  ('httpx', 'httpx HTTP Prober', '0.29+', '["passive"]', 0, datetime('now')),
  ('dnsx', 'dnsx', 'latest', '["passive"]', 0, datetime('now')),
  ('subfinder', 'Subfinder', 'latest', '["passive"]', 0, datetime('now')),
  ('amass', 'OWASP Amass', 'latest', '["passive"]', 0, datetime('now')),
  ('whatweb', 'WhatWeb', 'git', '["passive"]', 0, datetime('now')),
  ('testssl.sh', 'testssl.sh', 'git', '["passive"]', 0, datetime('now')),
  ('lighthouse', 'Google Lighthouse (Passive Rubric)', '1.0', '["passive"]', 0, datetime('now')),
  ('nuclei', 'Nuclei', 'latest', '["active"]', 1, datetime('now')),
  ('wapiti', 'Wapiti', '3.3.8', '["active"]', 1, datetime('now')),
  ('owasp-zap', 'OWASP ZAP', '2.17+', '["active"]', 1, datetime('now')),
  ('nmap', 'Nmap', '7.80+', '["active"]', 1, datetime('now'));
