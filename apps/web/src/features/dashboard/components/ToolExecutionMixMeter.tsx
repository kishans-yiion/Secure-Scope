import React from 'react';

export interface ToolExecutionMixProps {
  worked: number;
  skipped: number;
  denied: number;
  failed: number;
}

export function ToolExecutionMixMeter({ worked, skipped, denied, failed }: ToolExecutionMixProps) {
  const total = Math.max(1, worked + skipped + denied + failed);
  const pct = (n: number) => Math.round((n / total) * 100);

  return (
    <div style={{ display: 'grid', gap: '8px' }}>
      <div style={{ display: 'flex', height: '10px', borderRadius: '999px', overflow: 'hidden', background: '#1e293b' }}>
        <div style={{ width: `${pct(worked)}%`, background: '#10b981' }} title={`Worked: ${worked}`} />
        <div style={{ width: `${pct(skipped)}%`, background: '#f59e0b' }} title={`Skipped: ${skipped}`} />
        <div style={{ width: `${pct(denied)}%`, background: '#64748b' }} title={`Approval/Denied: ${denied}`} />
        <div style={{ width: `${pct(failed)}%`, background: '#ef4444' }} title={`Failed/Timed Out: ${failed}`} />
      </div>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '12px', fontSize: '12px' }}>
        <span>Worked: <strong>{worked}</strong></span>
        <span>Skipped: <strong>{skipped}</strong></span>
        <span>Denied/Approval: <strong>{denied}</strong></span>
        <span>Failed: <strong>{failed}</strong></span>
      </div>
    </div>
  );
}
