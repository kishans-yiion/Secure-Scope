export interface ScopeValidationInput {
  authorizedConfirmed: boolean;
  includeWapitiFull?: boolean;
  enableNmap?: boolean;
  activeScanApproved?: boolean;
  profile?: string;
}

export function validateScopeProfileApproval(input: ScopeValidationInput): { ok: boolean; code?: string; message?: string } {
  if (!input.authorizedConfirmed) {
    return {
      ok: false,
      code: 'AUTHORIZATION_REQUIRED',
      message: 'You must confirm domain authorization before starting a scan.',
    };
  }
  const wantsActive = Boolean(input.includeWapitiFull || input.enableNmap || (input.profile && input.profile !== 'basic'));
  if (wantsActive && !input.activeScanApproved) {
    return {
      ok: false,
      code: 'ACTIVE_APPROVAL_REQUIRED',
      message: 'Active tools (Wapiti full scan / Nmap / Standard+ profiles) require explicit active-scan approval (C-03).',
    };
  }
  return { ok: true };
}
