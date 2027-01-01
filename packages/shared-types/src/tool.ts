export interface ToolExecutionEntry {
  tool: string;
  mode: string;
  status: string;
  detail?: string;
}

export interface ScannerToolInventoryItem {
  id: string;
  name: string;
  version: string;
  status: 'available' | 'not_installed';
}
