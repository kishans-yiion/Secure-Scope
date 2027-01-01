# Secure Scope — AI-Powered Security Audit Platform

Authorized URL-based website security assessment, scope enforcement, two-layer evidence management, and SHA-256 attested PDF reporting.

## Quick Start
- **Environment:** Copy `.env.example` to `.env` and set `JWT_SECRET`, `SESSION_SECRET`, and optional `GEMINI_API_KEY`.
- **API:** `npm run dev:api` (`http://127.0.0.1:4000`)
- **Web:** `npm run dev:web` (`http://localhost:5173`)
- **Build All:** `npm run build`
- **API Tests (Unit + Integration + Security):** `npm --prefix apps/api test`
- **Scanner Tests:** `python -m unittest discover -s apps/scanner/tests/unit -p "test_*.py" -v`
- **Docs & Diagrams:** See [docs/README.md](docs/README.md) and [CHANGELOG.md](CHANGELOG.md)

## Folder Structure
```text
Secure-Scope/
├── apps/
│   ├── api/                 # Express + TypeScript + SQLite backend API
│   ├── scanner/             # Python modular scanner + 13+ integrated security tools
│   └── web/                 # React + TypeScript + Vite frontend
├── packages/
│   ├── report-templates/    # PDF 1.4 builder, HTML templates, SHA-256 verification
│   ├── shared-schemas/      # Shared validation schemas
│   └── shared-types/        # Shared TypeScript interfaces
├── docs/                    # Architecture diagrams, API catalog, tool catalog, guides
├── infra/                   # Configs, Dockerfiles, docker-compose, SQL migrations
├── scripts/                 # Setup, dev startup, and database backup scripts
├── storage/                 # Runtime database, evidence, reports, backups (gitignored)
└── tests/                   # E2E, performance, and security test suites
```
