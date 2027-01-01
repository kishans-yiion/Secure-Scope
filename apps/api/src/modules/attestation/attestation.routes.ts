import { Router } from 'express';
import { requireAuth, requirePermission } from '../../middleware/auth.js';
import { AttestationService } from './attestation.service.js';

export const attestationRouter = Router();
attestationRouter.use(requireAuth);
const attestationService = new AttestationService();

attestationRouter.post('/attestation/verify', requirePermission('report:read'), (req, res) => {
  const cid = req.auth!.activeCompanyId!;
  const result = attestationService.verifyIntegrity(cid, {
    sha256Hash: typeof req.body?.sha256Hash === 'string' ? req.body.sha256Hash : undefined,
    rawContent: typeof req.body?.rawContent === 'string' ? req.body.rawContent : undefined,
  });
  if (!result.ok) {
    res.status(400).json({ error: { code: 'VALIDATION_ERROR', message: result.error } });
    return;
  }
  res.json({
    verified: result.verified,
    computedHash: result.computedHash,
    status: result.status,
    matchedReport: result.matchedReport,
  });
});
