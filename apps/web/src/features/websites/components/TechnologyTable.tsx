import React from 'react';

function parseTechEntry(raw: string): { source: string; detail: string } {
  const idx = raw.indexOf(':');
  if (idx > 0 && idx < 24) {
    return {
      source: raw.slice(0, idx).trim(),
      detail: raw.slice(idx + 1).trim() || raw,
    };
  }
  return { source: 'Fingerprint', detail: raw };
}

export function TechnologyTable({ technologies }: { technologies: string[] }) {
  if (!technologies.length) {
    return <span className="muted">None detected</span>;
  }

  return (
    <div style={{ display: 'grid', gap: '6px' }}>
      <div style={{ fontSize: '0.8rem', fontWeight: 600 }}>
        {technologies.length} technology signal(s) detected
      </div>
      <table className="data-table" style={{ fontSize: '12.5px', margin: 0 }}>
        <thead>
          <tr>
            <th style={{ width: '40px', padding: '5px 8px' }}>#</th>
            <th style={{ width: '140px', padding: '5px 8px' }}>Source / Type</th>
            <th style={{ padding: '5px 8px' }}>Detected Technology</th>
          </tr>
        </thead>
        <tbody>
          {technologies.map((tech, idx) => {
            const { source, detail } = parseTechEntry(tech);
            return (
              <tr key={`${tech}-${idx}`}>
                <td style={{ padding: '5px 8px', color: '#38bdf8', fontWeight: 600 }}>#{idx + 1}</td>
                <td style={{ padding: '5px 8px', fontWeight: 600 }}>{source}</td>
                <td style={{ padding: '5px 8px', wordBreak: 'break-word' }}>{detail}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
