/**
 * Header.tsx
 * Top application header with status and user menu.
 */
import { Bell, Settings2 } from 'lucide-react'
import { Link, useLocation } from 'react-router-dom'
import type { MonitoringStatus } from '../../types';

interface HeaderProps {
  monitoringStatus: MonitoringStatus;
  alertCount: number;
  source?: string;
}

const STATUS_LABEL: Record<MonitoringStatus, string> = {
  active:     'Capturing',
  demo:       'Demo',
  paused:     'Capture off',
  error:      'Error',
  connecting: 'Connecting',
};

const STATUS_COLOR: Record<MonitoringStatus, string> = {
  active:     '#52e2bd',
  demo:       '#42D6C5',
  paused:     '#F59E0B',
  error:      '#EF4444',
  connecting: '#3B82F6',
};

export function Header({ monitoringStatus, alertCount, source }: HeaderProps) {
  const color = STATUS_COLOR[monitoringStatus];

  const { pathname } = useLocation()
  const titles: Record<string, string> = {
    '/': 'Network overview', '/live-traffic': 'Live traffic', '/devices': 'Devices',
    '/connections': 'Connections', '/threats': 'Threat detection', '/analytics': 'Analytics',
    '/settings': 'Settings'
  }
  return (
    <header className="app-header">
      <h1>{titles[pathname]}</h1>
      <Link className="capture-status" to="/settings" title="Manage capture">
        <span style={{ background: color }} />
        {monitoringStatus === 'paused' && source === 'Sample' ? 'Sample file' : STATUS_LABEL[monitoringStatus]}
        <Settings2 size={15}/>
      </Link>
      <Link className="alert-link" to="/threats" aria-label={alertCount + ' matching alerts'}>
        <Bell size={17} />{alertCount > 0 && <strong>{alertCount}</strong>}
      </Link>
    </header>
  )
}
