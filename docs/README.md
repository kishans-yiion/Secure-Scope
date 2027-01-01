# Secure Scope Documentation

Central documentation index for Secure Scope:

- **Architecture & Diagrams**: [architecture/README.md](file:///c:/Project/docs/architecture/README.md) & [architecture/diagrams/](file:///c:/Project/docs/architecture/diagrams/SYSTEM_WORKFLOW.md)
- **Security Tools & Execution Flow**: [tools/README.md](file:///c:/Project/docs/tools/README.md)
- **Database**: SQLite with tracked migrations in `apps/api/src/db/migrations/` and backups in `storage/database/backups/`
- **Protected Storage**: Evidence (`storage/evidence/`) and Reports (`storage/reports/`) managed via `apps/api/src/services/fileStorage.ts`
- **Testing**: Unit (`apps/api/tests/unit/`, `apps/scanner/tests/unit/`), Integration (`apps/api/tests/integration/`), Security (`apps/api/tests/security/`), and E2E (`tests/end-to-end/`)
