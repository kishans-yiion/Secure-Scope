import React from 'react';
import type { FindingRecord } from '@shared-types';

export function FindingDetail({ finding }: { finding: FindingRecord | null }) {
  if (!finding) {
    return <p className="muted">Select a finding to view per-page details and remediation guidance.</p>;
  }

  return (
    <div style={{ display: 'grid', gap: '8px', padding: '14px', borderRadius: '8px', border: '1px solid rgba(148, 163, 184, 0.2)' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <strong>{finding.finding_code || 'FIND'} — {finding.title}</strong>
        <span style={{ textTransform: 'uppercase', fontSize: '12px', fontWeight: 700 }}>{finding.severity}</span>
      </div>
      <div style={{ fontSize: '13px' }}><strong>Affected URL:</strong> {finding.affected_url}</div>
      <div style={{ fontSize: '13px' }}><strong>Status:</strong> {finding.status} &nbsp;|&nbsp; <strong>Retest:</strong> {finding.retest_result || 'Not Retested'}</div>
      {finding.root_cause && <div style={{ fontSize: '13px' }}><strong>Root Cause:</strong> {finding.root_cause}</div>}
      {finding.potential_impact && <div style={{ fontSize: '13px' }}><strong>Potential Impact:</strong> {finding.potential_impact}</div>}
      <div style={{ fontSize: '13px' }}><strong>Remediation:</strong> {finding.remediation_guidance}</div>
    </div>
  );
}
