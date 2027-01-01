# API Catalog

Base URL: `/api/v1`

- `GET /health` — Service health check
- `POST /auth/login`, `POST /auth/register`, `POST /auth/forgot-password`, `POST /auth/reset-password`, `POST /auth/mfa/enroll`, `POST /auth/mfa/verify`, `GET /auth/me`
- `GET /dashboard`, `POST /dashboard/reset`, `POST /clear-last`
- `POST /quick-scan` — Validated URL session creation & scan execution
- `GET /websites`, `POST /websites`, `PATCH /websites/:id`
- `GET /audits`, `POST /audits/:id/retest`, `POST /audits/:id/reports`
- `GET /scan-jobs`, `POST /scan-jobs/:jobId/retry-tool`, `GET /scan-jobs/:jobId/raw`
- `GET /findings`, `GET /findings/:id`, `PATCH /findings/:id`, `POST /findings/:id/remediation`, `POST /findings/:id/ai-explain`
- `GET /reports`, `GET /reports/:id`, `GET /reports/:id/pdf`, `POST /reports/verify`
- `GET /notifications`, `POST /notifications/:id/read`, `POST /notifications/read-all`, `DELETE /notifications`
- `GET /activity-logs`, `DELETE /activity-logs`
- `GET /scanners/status`, `GET /analytics`
