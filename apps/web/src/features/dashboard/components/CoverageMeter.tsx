import React from 'react';

export interface CoverageMeterProps {
  completed: number;
  failed: number;
  skipped: number;
  excluded: number;
}

export function CoverageMeter({ completed, failed, skipped, excluded }: CoverageMeterProps) {
  const applicable = completed + failed + skipped;
  const percent = applicable > 0 ? Math.round((completed / applicable) * 100) : 0;

  return (
    <div style={{ display: 'grid', gap: '8px' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '13px' }}>
        <strong>Assessment Coverage</strong>
        <strong>{percent}%</strong>
      </div>
      <div style={{ height: '10px', borderRadius: '999px', overflow: 'hidden', background: '#1e293b' }}>
        <div style={{ width: `${percent}%`, height: '100%', background: '#38bdf8' }} />
      </div>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '12px', fontSize: '12px' }}>
        <span>Completed: <strong>{completed}</strong></span>
        <span>Failed: <strong>{failed}</strong></span>
        <span>Skipped: <strong>{skipped}</strong></span>
        <span>Excluded: <strong>{excluded}</strong></span>
      </div>
    </div>
  );
}
