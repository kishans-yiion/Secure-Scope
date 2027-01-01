import React from 'react';

export interface ScopeProfileState {
  authorizedConfirmed: boolean;
  includeWapitiFull: boolean;
  enableNmap: boolean;
  activeScanApproved: boolean;
}

export interface ScopeEditorProps {
  value: ScopeProfileState;
  onChange: (next: ScopeProfileState) => void;
}

export function ScopeEditor({ value, onChange }: ScopeEditorProps) {
  const toggle = (key: keyof ScopeProfileState) => {
    onChange({ ...value, [key]: !value[key] });
  };

  return (
    <div className="scope-editor" style={{ display: 'grid', gap: '10px', padding: '12px', borderRadius: '8px', border: '1px solid rgba(148, 163, 184, 0.2)' }}>
      <label style={{ display: 'flex', alignItems: 'center', gap: '8px', cursor: 'pointer' }}>
        <input
          type="checkbox"
          checked={value.authorizedConfirmed}
          onChange={() => toggle('authorizedConfirmed')}
        />
        <span>Are you authorized for this domain? <strong>(Required)</strong></span>
      </label>

      <label style={{ display: 'flex', alignItems: 'center', gap: '8px', cursor: 'pointer' }}>
        <input
          type="checkbox"
          checked={value.includeWapitiFull}
          onChange={() => toggle('includeWapitiFull')}
        />
        <span>Include Active Vulnerability Scanning (Wapiti full mode)</span>
      </label>

      <label style={{ display: 'flex', alignItems: 'center', gap: '8px', cursor: 'pointer' }}>
        <input
          type="checkbox"
          checked={value.enableNmap}
          onChange={() => toggle('enableNmap')}
        />
        <span>Enable Nmap Port Scanning (top-100 ports only, single approved host)</span>
      </label>

      <label style={{ display: 'flex', alignItems: 'center', gap: '8px', cursor: 'pointer' }}>
        <input
          type="checkbox"
          checked={value.activeScanApproved}
          onChange={() => toggle('activeScanApproved')}
        />
        <span>Active Scan Approval (C-03): I explicitly approve active probing on this target.</span>
      </label>
    </div>
  );
}
