import type { NextFunction, Request, Response } from 'express';

const buckets = new Map<string, { count: number; resetAt: number }>();

export function rateLimit(windowMs = 60_000, maxRequests = 600) {
  return (req: Request, res: Response, next: NextFunction): void => {
    // Allow frequent dashboard/scan-job polling reads without throttling
    if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') {
      next();
      return;
    }

    const key = req.ip || 'local';
    const now = Date.now();
    const entry = buckets.get(key);
    if (!entry || entry.resetAt <= now) {
      buckets.set(key, { count: 1, resetAt: now + windowMs });
      next();
      return;
    }
    entry.count += 1;
    if (entry.count > maxRequests) {
      res.status(429).json({
        error: { code: 'RATE_LIMITED', message: 'Too many requests, please try again shortly.' },
      });
      return;
    }
    next();
  };
}
