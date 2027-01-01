import React from 'react';

export interface CrawledPageItem {
  url: string;
  status: number;
  title?: string;
}

export function WebsiteCrawling({ pages }: { pages: CrawledPageItem[] }) {
  if (!pages.length) {
    return <span className="muted">0 additional internal pages discovered</span>;
  }

  return (
    <div style={{ display: 'grid', gap: '6px' }}>
      <div style={{ fontSize: '0.8rem', fontWeight: 600 }}>
        {pages.length} internal page(s) checked
      </div>
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(3, minmax(0, 1fr))',
          gap: '6px',
        }}
      >
        {pages.map((p, idx) => {
          const ok = p.status >= 200 && p.status < 400;
          const badgeBg = ok ? 'rgba(16, 185, 129, 0.16)' : p.status >= 500 ? 'rgba(239, 68, 68, 0.16)' : 'rgba(245, 158, 11, 0.16)';
          const badgeFg = ok ? '#34d399' : p.status >= 500 ? '#f87171' : '#fbbf24';

          return (
            <div
              key={`${p.url}-${idx}`}
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                gap: '6px',
                padding: '5px 8px',
                borderRadius: '6px',
                border: '1px solid rgba(148, 163, 184, 0.2)',
                background: 'rgba(15, 23, 42, 0.35)',
                minWidth: 0,
              }}
            >
              {/* Part 1: Numbered URL & Title */}
              <div style={{ minWidth: 0, flex: 1 }}>
                <div
                  title={p.url}
                  style={{
                    fontSize: '12.5px',
                    fontWeight: 600,
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                    whiteSpace: 'nowrap',
                  }}
                >
                  <span style={{ color: '#38bdf8', marginRight: '4px' }}>#{idx + 1}</span>
                  {p.url}
                </div>
                {p.title && (
                  <div
                    className="muted"
                    title={p.title}
                    style={{
                      fontSize: '11.5px',
                      marginTop: '2px',
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    {p.title}
                  </div>
                )}
              </div>

              {/* Part 2: HTTP Status Badge */}
              <span
                style={{
                  flexShrink: 0,
                  padding: '2px 7px',
                  borderRadius: '999px',
                  fontSize: '11.5px',
                  fontWeight: 700,
                  background: badgeBg,
                  color: badgeFg,
                }}
              >
                {p.status}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
