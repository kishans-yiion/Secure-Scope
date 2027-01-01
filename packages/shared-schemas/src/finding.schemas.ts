export const FINDING_STATUSES = [
  'open',
  'in-progress',
  'fixed-pending-verification',
  'closed-verified',
] as const;
export const RETEST_RESULTS = ['Not Retested', 'Passed', 'Failed'] as const;
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
