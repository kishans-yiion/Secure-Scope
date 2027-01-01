import React, { useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { retestingApi } from '../api/retesting.api';

export interface RetestButtonProps {
  jobId: string;
  toolName: string;
  disabled?: boolean;
  onRetestTriggered?: (toolName: string) => void;
  onError?: (message: string) => void;
}

export function RetestButton({ jobId, toolName, disabled, onRetestTriggered, onError }: RetestButtonProps) {
  const [loading, setLoading] = useState(false);

  async function handleClick() {
    setLoading(true);
    try {
      await retestingApi.retryTool(jobId, toolName);
      onRetestTriggered?.(toolName);
    } catch (err) {
      onError?.(err instanceof Error ? err.message : 'Failed to trigger tool retest.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <button
      type="button"
      className="btn-secondary"
      disabled={disabled || loading}
      onClick={handleClick}
      title={`Re-test ${toolName} only`}
      style={{ display: 'inline-flex', alignItems: 'center', gap: '4px', padding: '4px 8px', fontSize: '12px' }}
    >
      <RefreshCw size={12} />
      {loading ? 'Retesting...' : 'Re-test'}
    </button>
  );
}
