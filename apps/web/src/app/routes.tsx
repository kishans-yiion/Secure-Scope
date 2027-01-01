import type { Tab } from '../shared/types';

export interface AppRoute {
  id: Tab;
  label: string;
  path: string;
}

export const APP_ROUTES: AppRoute[] = [
  { id: 'websites', label: 'Websites & Scope', path: '/websites' },
  { id: 'overview', label: 'Overview', path: '/overview' },
  { id: 'analytics', label: 'Analytics', path: '/analytics' },
  { id: 'findings', label: 'Findings', path: '/findings' },
  { id: 'reports', label: 'Reports', path: '/reports' },
  { id: 'governance', label: 'Governance', path: '/governance' },
  { id: 'logs', label: 'Activity Logs', path: '/logs' },
  { id: 'profile', label: 'Profile', path: '/profile' },
];
