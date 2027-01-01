# Changelog

All notable changes to **Secure Scope** are documented in this file.

## [Unreleased] — `develop`

### Repository & Governance
- Connected `C:\Secure Scope` as the primary repository to `https://github.com/kishans-yiion/Secure-Scope.git`.
- Organized branches: `main` (verified baseline), `develop` (active development), `feat/monorepo-foundation`, `style/dashboard-risk-cards`, `feat/ui-animations-and-branding`, `feat/visual-assets-and-palette`, and `chore/repo-cleanup`.
- Removed duplicate root `Diagrams/` files (retained canonical copies in `docs/architecture/diagrams/`), removed `apps/web/tsconfig.tsbuildinfo` build cache, and removed broken `tools/antigravity-cli` gitlink.
- Updated `.gitignore` to exclude `*.tsbuildinfo` and `tools/antigravity-cli/`.

### UI, Branding & Visual Polish
- Integrated 4 coordinated section illustrations (`website-scanning.jpg`, `risk-analytics.jpg`, `vulnerability-detection.jpg`, `verified-reports.jpg`) into `apps/web/public/illustrations/`.
- Applied dark navy (`#0B1120` / `#151F32`) and emerald (`#10B981`) color palette across the frontend.
- Added animated Shield-Lock brand logo, custom SVG favicon, single-line glass header, loading effects, and page-transition animations.
- Updated page title to `Secure Scope`.
- Refined Security Dashboard Risk & Coverage cards, severity meters, technology tables, and per-page findings display.

### Core Platform (Phases 1–4)
- **Monorepo Structure:** Root workspaces for `apps/web`, `apps/api`, `apps/scanner`, and `packages/*` (`shared-types`, `shared-schemas`, `report-templates`).
- **Scanner Engine:** Modular Python scanner with 17 integrated tools, sequential execution flow, approval gates, `--only-tool` retesting, and normalized parsers (`wapiti`, `nmap`, `nuclei`, `zap`).
- **Backend API:** Modular domain routes, `tool_executions` & `tool_execution_attempts` persistence, `tool_catalog`, SSRF/scope enforcement, genuine PDF 1.4 generation with SHA-256 attestation verification, and production audit-log delete protection.
- **Verification:** `apps/api` build + 10/10 tests passing, `apps/web` TypeScript + Vite build passing, `apps/scanner` 9/9 unit tests passing, and SSRF scope-enforcement test passing.
