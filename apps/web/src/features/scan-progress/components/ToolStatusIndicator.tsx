import React from 'react';

const STATUS_COLORS: Record<string, { bg: string; fg: string; label: string }> = {
  completed: { bg: 'rgba(16, 185, 129, 0.16)', fg: '#34d399', label: 'Completed' },
  completed_with_findings: { bg: 'rgba(16, 185, 129, 0.16)', fg: '#34d399', label: 'Completed (Findings)' },
  completed_no_findings: { bg: 'rgba(16, 185, 129, 0.16)', fg: '#34d399', label: 'Completed (Clean)' },
  running: { bg: 'rgba(56, 189, 248, 0.16)', fg: '#38bdf8', label: 'Running' },
  queued: { bg: 'rgba(148, 163, 184, 0.16)', fg: '#cbd5e1', label: 'Queued' },
  pending: { bg: 'rgba(148, 163, 184, 0.16)', fg: '#cbd5e1', label: 'Pending' },
  timed_out: { bg: 'rgba(245, 158, 11, 0.16)', fg: '#fbbf24', label: 'Timed Out' },
  skipped: { bg: 'rgba(245, 158, 11, 0.16)', fg: '#fbbf24', label: 'Skipped' },
  approval_required: { bg: 'rgba(245, 158, 11, 0.16)', fg: '#fbbf24', label: 'Approval Required' },
  blocked: { bg: 'rgba(239, 68, 68, 0.16)', fg: '#f87171', label: 'Blocked' },
  failed: { bg: 'rgba(239, 68, 68, 0.16)', fg: '#f87171', label: 'Failed' },
  cancelled: { bg: 'rgba(148, 163, 184, 0.16)', fg: '#94a3b8', label: 'Cancelled' },
  not_installed: { bg: 'rgba(148, 163, 184, 0.16)', fg: '#94a3b8', label: 'Not Installed' },
  unsupported: { bg: 'rgba(148, 163, 184, 0.16)', fg: '#94a3b8', label: 'Unsupported' },
  parse_failed: { bg: 'rgba(239, 68, 68, 0.16)', fg: '#f87171', label: 'Parse Failed' },
};

export function ToolStatusIndicator({ status }: { status: string }) {
  const normalized = (status || 'pending').toLowerCase();
  const style = STATUS_COLORS[normalized] ?? {
    bg: 'rgba(148, 163, 184, 0.16)',
    fg: '#cbd5e1',
    label: status || 'Unknown',
  };

  return (
    <span
      style={{
        display: 'inline-block',
        padding: '2px 8px',
        borderRadius: '999px',
        fontSize: '12px',
        fontWeight: 600,
        backgroundColor: style.bg,
        color: style.fg,
      }}
    >
      {style.label}
    </span>
  );
}
