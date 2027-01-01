import express from 'express';
import cookieParser from 'cookie-parser';
import cors from 'cors';
import helmet from 'helmet';
import { securityConfig } from './config/security.js';
import { initSchema, seedIfEmpty } from './db/database.js';
import { correlationMiddleware } from './middleware/auth.js';
import { errorHandler } from './middleware/errorHandler.js';
import { rateLimit } from './middleware/rateLimit.js';
import { authRouter } from './modules/authentication/auth.routes.js';
import { websitesRouter } from './modules/websites/websites.routes.js';
import { authorizationsRouter } from './modules/authorizations/authorizations.routes.js';
import { auditsRouter } from './modules/audits/audits.routes.js';
import { scanJobsRouter } from './modules/scan-jobs/scan-jobs.routes.js';
import { findingsRouter } from './modules/findings/findings.routes.js';
import { aiAnalysisRouter } from './modules/ai-analysis/ai-analysis.routes.js';
import { remediationRouter } from './modules/remediation/remediation.routes.js';
import { retestingRouter } from './modules/retesting/retesting.routes.js';
import { reportsRouter } from './modules/reports/reports.routes.js';
import { attestationRouter } from './modules/attestation/attestation.routes.js';
import { activityLogsRouter } from './modules/activity-logs/activity-logs.routes.js';
import { companiesRouter } from './modules/companies/companies.routes.js';
import { notificationsRouter } from './modules/notifications/notifications.routes.js';

export function createApp() {
  initSchema();
  seedIfEmpty();

  const app = express();
  app.use(helmet());
  app.use(cors(securityConfig.cors));
  app.use(express.json({ limit: securityConfig.jsonLimit }));
  app.use(cookieParser());
  app.use(correlationMiddleware);
  app.use(rateLimit(securityConfig.rateLimit.windowMs, securityConfig.rateLimit.maxRequests));

  app.get('/api/v1/health', (_req, res) => {
    res.json({ status: 'ok', service: 'securescope-api', timestamp: new Date().toISOString() });
  });

  app.use('/api/v1/auth', authRouter);
  app.use('/api/v1', websitesRouter);
  app.use('/api/v1', authorizationsRouter);
  app.use('/api/v1', auditsRouter);
  app.use('/api/v1', scanJobsRouter);
  app.use('/api/v1', findingsRouter);
  app.use('/api/v1', aiAnalysisRouter);
  app.use('/api/v1', remediationRouter);
  app.use('/api/v1', retestingRouter);
  app.use('/api/v1', reportsRouter);
  app.use('/api/v1', attestationRouter);
  app.use('/api/v1', activityLogsRouter);
  app.use('/api/v1', companiesRouter);
  app.use('/api/v1', notificationsRouter);

  app.use(errorHandler);

  return app;
}
