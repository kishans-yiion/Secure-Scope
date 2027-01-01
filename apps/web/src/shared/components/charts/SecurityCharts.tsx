import React from 'react';

export function RiskGauge({ score, category }: { score: number; category: string }) {
  const clamped = Math.max(0, Math.min(100, score));
  const radius = 64;
  const cx = 95;
  const cy = 86;
  const circ = Math.PI * radius;
  const offset = circ - (clamped / 100) * circ;
  const stroke =
    category === 'Critical' ? '#f43f5e' : category === 'High' ? '#fb923c' : category === 'Medium' ? '#fbbf24' : '#34d399';

  const angleRad = Math.PI - (clamped / 100) * Math.PI;
  const needleX = cx + radius * Math.cos(angleRad);
  const needleY = cy - radius * Math.sin(angleRad);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center' }}>
      <svg width="190" height="108" viewBox="0 0 190 108">
        <defs>
          <linearGradient id="riskArcGrad" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#34d399" />
            <stop offset="35%" stopColor="#fbbf24" />
            <stop offset="68%" stopColor="#fb923c" />
            <stop offset="100%" stopColor="#f43f5e" />
          </linearGradient>
        </defs>
        <path
          d={`M ${cx - radius} ${cy} A ${radius} ${radius} 0 0 1 ${cx + radius} ${cy}`}
          fill="none"
          stroke="#1e293b"
          strokeWidth="14"
          strokeLinecap="round"
        />
        <path
          d={`M ${cx - radius} ${cy} A ${radius} ${radius} 0 0 1 ${cx + radius} ${cy}`}
          fill="none"
          stroke="url(#riskArcGrad)"
          strokeWidth="14"
          strokeLinecap="round"
          strokeDasharray={circ}
          strokeDashoffset={offset}
        />
        <circle cx={needleX} cy={needleY} r="6" fill="#f8fafc" stroke={stroke} strokeWidth="3" />
        <text x={cx} y="66" textAnchor="middle" fill="#f8fafc" fontSize="26" fontWeight="700">
          {clamped}
        </text>
        <text x={cx} y="85" textAnchor="middle" fill={stroke} fontSize="12.5" fontWeight="700">
          {category} Risk
        </text>
        <text x={cx - radius} y="102" textAnchor="middle" fill="#94a3b8" fontSize="10">0</text>
        <text x={cx + radius} y="102" textAnchor="middle" fill="#94a3b8" fontSize="10">100</text>
      </svg>
    </div>
  );
}

export function SeverityDonut({ rows }: { rows: Array<{ severity: string; count: number }> }) {
  const colors: Record<string, string> = {
    critical: '#ef4444',
    high: '#f97316',
    medium: '#f59e0b',
    low: '#38bdf8',
    info: '#94a3b8',
  };
  const total = rows.reduce((s, r) => s + r.count, 0);
  const radius = 70;
  const circ = 2 * Math.PI * radius;
  let acc = 0;

  return (
    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-around', gap: 28, flexWrap: 'wrap', padding: '8px 0' }}>
      <svg width="190" height="190" viewBox="0 0 190 190">
        <circle cx="95" cy="95" r={radius} fill="none" stroke="#24324a" strokeWidth="22" />
        {total > 0 &&
          rows.map((r) => {
            const frac = r.count / total;
            const dash = frac * circ;
            const seg = (
              <circle
                key={r.severity}
                cx="95"
                cy="95"
                r={radius}
                fill="none"
                stroke={colors[r.severity] || '#94a3b8'}
                strokeWidth="22"
                strokeDasharray={`${dash} ${circ - dash}`}
                strokeDashoffset={-acc}
                transform="rotate(-90 95 95)"
              />
            );
            acc += dash;
            return seg;
          })}
        <text x="95" y="90" textAnchor="middle" fill="#e2e8f0" fontSize="26" fontWeight="700">
          {total}
        </text>
        <text x="95" y="112" textAnchor="middle" fill="#94a3b8" fontSize="12">
          Findings
        </text>
      </svg>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
        {['critical', 'high', 'medium', 'low', 'info'].map((sev) => {
          const found = rows.find((r) => r.severity === sev)?.count ?? 0;
          return (
            <div key={sev} style={{ display: 'flex', alignItems: 'center', gap: 10, fontSize: '0.95rem' }}>
              <span style={{ width: 12, height: 12, borderRadius: '50%', background: colors[sev] }} />
              <span style={{ textTransform: 'capitalize', width: 80 }}>{sev}</span>
              <strong>{found}</strong>
            </div>
          );
        })}
      </div>
    </div>
  );
}
