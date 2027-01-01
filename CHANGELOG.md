# Changelog

All notable changes to **Secure Scope** are documented in this file.

## [Unreleased] — `develop`

### Repository & Governance
- Connected `C:\Secure Scope` as the primary repository to `https://github.com/kishans-yiion/Secure-Scope.git`.
- Organized branches: `main` (verified baseline), `develop` (active development), `feat/monorepo-foundation`, `style/dashboard-risk-cards`, `feat/ui-animations-and-branding`, `feat/visual-assets-and-palette`, `chore/repo-cleanup`, `style/remove-section-illustrations`, `feat/top-center-animated-notifications`, `style/minimal-header`, and `chore/fix-docs-and-script-paths`.
- Removed duplicate root `Diagrams/` files (retained canonical copies in `docs/architecture/diagrams/`), removed `apps/web/tsconfig.tsbuildinfo` build cache, and removed broken `tools/antigravity-cli` gitlink.
- Replaced stale `c:/Project` paths with relative links across `README.md`, `docs/`, and dynamic `$PSScriptRoot` resolution in `scripts/`.
- Updated `.gitignore` to exclude `*.tsbuildinfo` and `tools/antigravity-cli/`.

### UI, Branding & Visual Polish
- Pinned animated top-center notifications (`10s` auto-dismiss with countdown bar, then archived to Notifications), with `skipArchive` guard for notification-clear/reset messages.
- Updated approval/confirmation dialogs (including **Reset All Workspace Data?**) with pop-in/out animations and no auto-fade until approved or cancelled.
- Simplified topbar header to unread notifications + active scan status, and matched lower glass transparency across `body`, `.sidebar`, `.topbar`, and `.card` so `bg-security.jpg` shows clearly.
- Removed section illustration banners (`apps/web/public/illustrations/`) while retaining the dark navy (`#0B1120` / `#151F32`) and emerald (`#10B981`) palette, animated Shield-Lock logo, SVG favicon, and page-transition animations.
- Refined Security Dashboard Risk & Coverage cards, severity meters, technology tables, and per-page findings display.

### Core Platform (Phases 1–4)
- **Monorepo Structure:** Root workspaces for `apps/web`, `apps/api`, `apps/scanner`, and `packages/*` (`shared-types`, `shared-schemas`, `report-templates`).
- **Scanner Engine:** Modular Python scanner with 17 integrated tools, sequential execution flow, approval gates, `--only-tool` retesting, and normalized parsers (`wapiti`, `nmap`, `nuclei`, `zap`).
- **Backend API:** Modular domain routes, `tool_executions` & `tool_execution_attempts` persistence, `tool_catalog`, SSRF/scope enforcement, genuine PDF 1.4 generation with SHA-256 attestation verification, and production audit-log delete protection.
- **Verification:** `apps/api` build + 10/10 tests passing, `apps/web` TypeScript + Vite build passing, `apps/scanner` 9/9 unit tests passing, and SSRF scope-enforcement test passing.
