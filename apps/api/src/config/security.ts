import { env } from './env.js';

export const securityConfig = {
  cors: {
    origin: env.webOrigins,
    credentials: true,
  },
  rateLimit: {
    windowMs: Number(process.env.RATE_LIMIT_WINDOW_MS || 60 * 1000),
    maxRequests: Number(process.env.RATE_LIMIT_MAX_REQUESTS || 600),
  },
  jsonLimit: '1mb',
};
