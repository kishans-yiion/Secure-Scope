import React from 'react';
import { RetestButton } from '../../retesting/components/RetestButton';
import { ToolStatusIndicator } from './ToolStatusIndicator';

export interface ToolExecutionRow {
  tool: string;
  mode: string;
  status: string;
  detail?: string;
  attempt_number?: number;
  duration_ms?: number;
  findings_count?: number;
}

export interface ToolExecutionTableProps {
  jobId: string;
  tools: ToolExecutionRow[];
  onRetestTriggered?: (toolName: string) => void;
  onRequestApproval?: (toolName: string) => void;
  onError?: (message: string) => void;
}

export function ToolExecutionTable({
  jobId,
  tools,
  onRetestTriggered,
  onRequestApproval,
  onError,
}: ToolExecutionTableProps) {
  if (!tools.length) {
    return <p className="muted">No tool execution records available for this scan job.</p>;
  }

  return (
    <table className="data-table">
      <thead>
        <tr>
          <th style={{ width: '48px' }}>Seq</th>
          <th>Tool</th>
          <th>Mode</th>
          <th>Status</th>
          <th>Duration</th>
          <th>Findings</th>
          <th>Detail</th>
          <th>Action</th>
        </tr>
      </thead>
      <tbody>
        {tools.map((row, idx) => {
          const isApprovalReq = row.status === 'approval_required' || row.status === 'skipped_approval_required';
          return (
            <tr key={`${row.tool}-${idx}`}>
              <td style={{ color: '#38bdf8', fontWeight: 700 }}>#{idx + 1}</td>
              <td>{row.tool}</td>
              <td>{row.mode || 'passive'}</td>
              <td>
                <ToolStatusIndicator status={row.status} />
              </td>
              <td>{typeof row.duration_ms === 'number' ? `${row.duration_ms} ms` : '—'}</td>
              <td>{typeof row.findings_count === 'number' ? row.findings_count : '—'}</td>
              <td style={{ maxWidth: '340px', fontSize: '12px' }}>{row.detail || '—'}</td>
              <td>
                {isApprovalReq ? (
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={() => onRequestApproval?.(row.tool)}
                    style={{ padding: '4px 8px', fontSize: '12px' }}
                  >
                    Request Approval
                  </button>
                ) : (
                  <RetestButton
                    jobId={jobId}
                    toolName={row.tool}
                    onRetestTriggered={onRetestTriggered}
                    onError={onError}
                  />
                )}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}
