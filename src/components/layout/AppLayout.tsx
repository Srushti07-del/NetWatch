/**
 * AppLayout.tsx
 * Root application shell: sidebar + header + main content area.
 */
import { useState, useCallback } from 'react';
import { Outlet } from 'react-router-dom';
import { Header } from './Header';
import { Sidebar } from './Sidebar';
import type { MonitoringStatus } from '../../types';
import { IS_DEMO_MODE } from '../../services/api';

import { readApi, type CaptureStatus } from '../Capture'
import { useApi } from '../../hooks/useApi'
import type { SecurityEvent } from '../../types'

export function AppLayout() {
  const load = useCallback(async (signal: AbortSignal) => {
    if (IS_DEMO_MODE) return null
    const status = await readApi<CaptureStatus>('capture', signal)
    const events = await readApi<SecurityEvent[]>('security-events', signal)
    return {status, events}
  }, [])
  const {data,error} = useApi(load)
  const status = data?.status
  const monitoring: MonitoringStatus = IS_DEMO_MODE ? 'demo' : error || status?.error ? 'error'
    : status?.running ? 'active' : status ? 'paused' : 'connecting'
  let preferences
  try {
    preferences = JSON.parse(localStorage.getItem('netwatch.settings') || '{}')
  } catch {
    preferences = {}
  }
  const notifications = preferences?.notifications
  const count = data?.events.filter(event => notifications
    ? notifications.enabled && notifications[event.severity]
    : event.severity === 'critical' || event.severity === 'high').length ?? 0

  const [sidebarCollapsed, setSidebarCollapsed] = useState(() =>
    typeof window !== 'undefined' ? window.innerWidth < 768 : false
  );

  return (
    <div
      style={{
        display: 'flex',
        height: '100vh',
        overflow: 'hidden',
        background: '#0B1220',
      }}
    >
      <Sidebar
        collapsed={sidebarCollapsed}
        onToggle={() => setSidebarCollapsed((v) => !v)}
      />

      <div style={{ flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden', minWidth: 0 }}>
        <Header source={status?.source} monitoringStatus={monitoring} alertCount={count} />

        <main className="app-main-content">
          <div data-density={preferences?.tableDensity} style={{display:"contents"}}><Outlet /></div>
        </main>
      </div>
    </div>
  );
}
