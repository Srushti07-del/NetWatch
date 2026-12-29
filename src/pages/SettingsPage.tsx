import { CaptureControls } from '../components/Capture';

import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Bell,
  CheckCircle,
  Copy,
  Save,
  Shield,

  X,
} from 'lucide-react';
import { API_BASE_URL, IS_DEMO_MODE } from '../services/api';

const STORAGE_KEY = 'netwatch.settings';

interface LocalSettings {
  tableDensity: 'comfortable' | 'compact';
  notifications: {
    enabled: boolean;
    critical: boolean;
    high: boolean;
    medium: boolean;
  };
}

const DEFAULT_SETTINGS: LocalSettings = {
  tableDensity: 'comfortable',
  notifications: {
    enabled: true,
    critical: true,
    high: true,
    medium: false,
  },
};

export function SettingsPage() {
  const [settings, setSettings] = useState<LocalSettings>(DEFAULT_SETTINGS);
  const [pendingChanges, setPendingChanges] = useState<Partial<LocalSettings>>({});
  const [saveStatus, setSaveStatus] = useState<{ message: string; type: 'success' | 'error' } | null>(null);

  useEffect(() => {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        // Strip stale theme property from previously saved settings
        const { theme: _theme, ...rest } = parsed;
        setSettings({ ...DEFAULT_SETTINGS, ...rest });
      }
    } catch {
      // Ignore malformed persisted settings; use defaults.
    }
  }, []);

  const handleSave = useCallback(() => {
    try {
      const next = { ...settings, ...pendingChanges };
      localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
      document.body.dataset.density = next.tableDensity;
      window.dispatchEvent(new Event('capture-change'));
      setSettings(next);
      setPendingChanges({});
      setSaveStatus({ message: 'Settings saved locally', type: 'success' });
    } catch {
      setSaveStatus({ message: 'Failed to save settings', type: 'error' });
    }
  }, [settings, pendingChanges]);

  const handleReset = useCallback(() => {
    setSettings(JSON.parse(localStorage.getItem(STORAGE_KEY) || 'null') ?? DEFAULT_SETTINGS);
    setPendingChanges({});
    setSaveStatus(null);
  }, []);

  const dismissSaveStatus = useCallback(() => {
    setSaveStatus(null);
  }, []);

  useEffect(() => {
    if (!saveStatus) return;
    const timer = setTimeout(() => setSaveStatus(null), 4000);
    return () => clearTimeout(timer);
  }, [saveStatus]);

  const setField = useCallback((path: string, value: unknown) => {
    const [, key] = path.split('.');
    const changes = key
      ? { notifications: { ...settings.notifications, [key]: value } }
      : { [path]: value };
    setPendingChanges(prev => ({ ...prev, ...changes }));
    setSettings(prev => ({ ...prev, ...changes }));
  }, [settings]);

  const modeLabel = IS_DEMO_MODE ? 'Demo Mode' : 'API Mode';
  const apiBaseUrl = API_BASE_URL || '(not configured)';

  const hasPendingChanges = Object.keys(pendingChanges).length > 0;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20, padding: 20, minHeight: 0 }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 16, flexWrap: 'wrap' }}>
        <div>
          <h2 style={{ margin: 0, color: '#F1F5F9', fontSize: 20, fontWeight: 700 }}>
            Settings
          </h2>
          <p style={{ margin: '4px 0 0', color: '#94A3B8', fontSize: 13 }}>
            Application configuration and monitoring preferences.
          </p>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 7, background: IS_DEMO_MODE ? 'rgba(66, 214, 197, 0.08)' : 'rgba(59, 130, 246, 0.08)', border: IS_DEMO_MODE ? '1px solid rgba(66, 214, 197, 0.2)' : '1px solid rgba(59, 130, 246, 0.2)', borderRadius: 8, padding: '6px 14px' }}>
            <div style={{ width: 7, height: 7, borderRadius: '50%', background: IS_DEMO_MODE ? '#42D6C5' : '#3B82F6', boxShadow: IS_DEMO_MODE ? '0 0 6px rgba(66, 214, 197, 0.6)' : '0 0 6px rgba(59, 130, 246, 0.6)' }} />
            <span style={{ color: IS_DEMO_MODE ? '#42D6C5' : '#3B82F6', fontSize: 12, fontWeight: 600 }}>{modeLabel}</span>
          </div>
          <button
            onClick={handleSave}
            disabled={!hasPendingChanges}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: 6,
              background: !hasPendingChanges ? '#1E2D45' : '#3B82F6',
              border: !hasPendingChanges ? '1px solid #2a3f5f' : 'none',
              borderRadius: 8,
              padding: '8px 14px',
              color: '#F1F5F9',
              fontSize: 13,
              fontWeight: 600,
              cursor: !hasPendingChanges ? 'not-allowed' : 'pointer',
              opacity: !hasPendingChanges ? 0.5 : 1,
            }}
          >
            <Save size={14} />
            <span>Save</span>
          </button>
          <button
            onClick={handleReset}
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: 6,
              background: '#1E2D45',
              border: '1px solid #2a3f5f',
              borderRadius: 8,
              padding: '8px 14px',
              color: '#94A3B8',
              fontSize: 13,
              fontWeight: 600,
              cursor: 'pointer',
            }}
          >
            <X size={14} />
            <span>Reset</span>
          </button>
        </div>
      </div>

      {saveStatus && (
        <div
          style={{
            background: saveStatus.type === 'success' ? 'rgba(16, 185, 129, 0.15)' : 'rgba(239, 68, 68, 0.15)',
            border: saveStatus.type === 'success' ? '1px solid rgba(16, 185, 129, 0.3)' : '1px solid rgba(239, 68, 68, 0.3)',
            borderRadius: 8,
            color: saveStatus.type === 'success' ? '#10B981' : '#EF4444',
            fontSize: 12,
            fontWeight: 600,
            padding: '8px 12px',
            display: 'flex',
            alignItems: 'center',
            gap: 8,
          }}
        >
          {saveStatus.type === 'success' ? <CheckCircle size={14} /> : <AlertTriangle size={14} />}
          {saveStatus.message}
          <button
            onClick={dismissSaveStatus}
            style={{
              background: 'none',
              border: 'none',
              color: saveStatus.type === 'success' ? '#10B981' : '#EF4444',
              cursor: 'pointer',
              padding: 2,
            }}
          >
            <X size={12} />
          </button>
        </div>
      )}

      {!IS_DEMO_MODE && <CaptureControls />}

      <section style={{ background: '#141F30', border: '1px solid #1E2D45', borderRadius: 12, overflow: 'hidden', display: 'flex', flexDirection: 'column' }}>
        <div style={{ padding: '16px 20px', borderBottom: '1px solid #1E2D45', display: 'flex', alignItems: 'center', gap: 10 }}>
          <div style={{ width: 28, height: 28, borderRadius: 7, background: 'rgba(59, 130, 246, 0.1)', display: 'flex', alignItems: 'center', justifyContent: 'center', color: '#3B82F6' }}>
            <Bell size={16} />
          </div>
          <div>
            <h3 style={{ margin: 0, color: '#F1F5F9', fontSize: 15, fontWeight: 600 }}>
              Notification Preferences
            </h3>
            <p style={{ margin: '2px 0 0', color: '#94A3B8', fontSize: 12 }}>
              Local notification display preferences
            </p>
          </div>
        </div>
        <div style={{ padding: 20, display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '10px 16px', background: '#0D1726', border: '1px solid #1E2D45', borderRadius: 8 }}>
            <span style={{ color: '#F1F5F9', fontSize: 13 }}>
              Enable notifications
            </span>
            <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer', margin: 0 }}>
              <input
                type="checkbox"
                checked={settings.notifications.enabled}
                onChange={(e) => setField('notifications.enabled', e.target.checked)}
                style={{ width: 16, height: 16, accentColor: '#42D6C5' }}
              />
              <span style={{ color: '#94A3B8', fontSize: 12 }}>Enabled</span>
            </label>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '10px 16px', background: '#0D1726', border: '1px solid #1E2D45', borderRadius: 8 }}>
            <span style={{ color: '#F1F5F9', fontSize: 13 }}>
              Critical alerts
            </span>
            <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer', margin: 0 }}>
              <input
                type="checkbox"
                checked={settings.notifications.critical}
                onChange={(e) => setField('notifications.critical', e.target.checked)}
                style={{ width: 16, height: 16, accentColor: '#42D6C5' }}
              />
              <span style={{ color: '#94A3B8', fontSize: 12 }}>Enabled</span>
            </label>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '10px 16px', background: '#0D1726', border: '1px solid #1E2D45', borderRadius: 8 }}>
            <span style={{ color: '#F1F5F9', fontSize: 13 }}>
              High-severity alerts
            </span>
            <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer', margin: 0 }}>
              <input
                type="checkbox"
                checked={settings.notifications.high}
                onChange={(e) => setField('notifications.high', e.target.checked)}
                style={{ width: 16, height: 16, accentColor: '#42D6C5' }}
              />
              <span style={{ color: '#94A3B8', fontSize: 12 }}>Enabled</span>
            </label>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '10px 16px', background: '#0D1726', border: '1px solid #1E2D45', borderRadius: 8 }}>
            <span style={{ color: '#F1F5F9', fontSize: 13 }}>
              Medium-severity alerts
            </span>
            <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer', margin: 0 }}>
              <input
                type="checkbox"
                checked={settings.notifications.medium}
                onChange={(e) => setField('notifications.medium', e.target.checked)}
                style={{ width: 16, height: 16, accentColor: '#42D6C5' }}
              />
              <span style={{ color: '#94A3B8', fontSize: 12 }}>Enabled</span>
            </label>
          </div>
          <span style={{ color: '#94A3B8', fontSize: 11, fontStyle: 'italic' }}>
            Choose which capture alerts count toward the header badge.
          </span>
        </div>
      </section>

      <section style={{ background: '#141F30', border: '1px solid #1E2D45', borderRadius: 12, overflow: 'hidden', display: 'flex', flexDirection: 'column' }}>
        <div style={{ padding: '16px 20px', borderBottom: '1px solid #1E2D45', display: 'flex', alignItems: 'center', gap: 10 }}>
          <div style={{ width: 28, height: 28, borderRadius: 7, background: 'rgba(59, 130, 246, 0.1)', display: 'flex', alignItems: 'center', justifyContent: 'center', color: '#3B82F6' }}>
            <Shield size={16} />
          </div>
          <div>
            <h3 style={{ margin: 0, color: '#F1F5F9', fontSize: 15, fontWeight: 600 }}>
              API Connection
            </h3>
            <p style={{ margin: '2px 0 0', color: '#94A3B8', fontSize: 12 }}>
              Backend API configuration (read-only)
            </p>
          </div>
        </div>
        <div style={{ padding: 20, display: 'grid', gridTemplateColumns: '1fr', gap: 16 }}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <label style={{ color: '#94A3B8', fontSize: 12, fontWeight: 500, textTransform: 'uppercase', letterSpacing: '0.06em' }}>
              Current Mode
            </label>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, background: '#0D1726', border: '1px solid #1E2D45', borderRadius: 8, padding: '8px 12px' }}>
              <div style={{ width: 7, height: 7, borderRadius: '50%', background: IS_DEMO_MODE ? '#42D6C5' : '#3B82F6', boxShadow: IS_DEMO_MODE ? '0 0 6px rgba(66, 214, 197, 0.6)' : '0 0 6px rgba(59, 130, 246, 0.6)' }} />
              <span style={{ color: '#F1F5F9', fontSize: 13, fontWeight: 600 }}>{modeLabel}</span>
            </div>
            <span style={{ color: '#94A3B8', fontSize: 11 }}>
              {IS_DEMO_MODE ? 'Using illustrative mock data.' : 'Using configured API backend.'}
            </span>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <label style={{ color: '#94A3B8', fontSize: 12, fontWeight: 500, textTransform: 'uppercase', letterSpacing: '0.06em' }}>
              API Base URL
            </label>
            <div style={{ display: 'flex', gap: 8, background: '#0D1726', border: '1px solid #1E2D45', borderRadius: 8, overflow: 'hidden' }}>
              <span style={{ color: '#94A3B8', fontSize: 12, fontFamily: 'monospace', padding: '8px 12px', flexShrink: 0 }}>{apiBaseUrl}</span>
              <button
                onClick={() => {
                  if (apiBaseUrl === '(not configured)') return;
                  navigator.clipboard.writeText(apiBaseUrl);
                }}
                style={{ background: '#1E2D45', border: 'none', borderRadius: 0, padding: '8px 12px', color: '#94A3B8', cursor: 'pointer' }}
                title="Copy"
              >
                <Copy size={14} />
              </button>
            </div>
            <span style={{ color: '#EF4444', fontSize: 11 }}>
              Vite environment variables are build-time only. They cannot be
              changed from the browser. Edit .env and rebuild to reconfigure.
            </span>
          </div>
        </div>
      </section>

      <section style={{ background: '#141F30', border: '1px solid #1E2D45', borderRadius: 12, overflow: 'hidden', display: 'flex', flexDirection: 'column' }}>
        <div style={{ padding: '16px 20px', borderBottom: '1px solid #1E2D45', display: 'flex', alignItems: 'center', gap: 10 }}>
          <div style={{ width: 28, height: 28, borderRadius: 7, background: 'rgba(139, 92, 246, 0.1)', display: 'flex', alignItems: 'center', justifyContent: 'center', color: '#8B5CF6' }}>
            <Shield size={16} />
          </div>
          <div>
            <h3 style={{ margin: 0, color: '#F1F5F9', fontSize: 15, fontWeight: 600 }}>
              User Preferences
            </h3>
            <p style={{ margin: '2px 0 0', color: '#94A3B8', fontSize: 12 }}>
              Local browser preferences
            </p>
          </div>
        </div>
        <div style={{ padding: 20, display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 16 }}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <label style={{ color: '#94A3B8', fontSize: 12, fontWeight: 500, textTransform: 'uppercase', letterSpacing: '0.06em' }}>
              Table Density
            </label>
            <select
              value={settings.tableDensity}
              onChange={(e) => setField('tableDensity', e.target.value)}
              style={{
                background: '#0D1726',
                border: '1px solid #1E2D45',
                borderRadius: 8,
                color: '#F1F5F9',
                padding: '8px 12px',
                fontSize: 13,
              }}
            >
              <option value="comfortable">Comfortable</option>
              <option value="compact">Compact</option>
            </select>
            <span style={{ color: '#94A3B8', fontSize: 11 }}>Persisted locally in browser</span>
          </div>
        </div>
      </section>

    </div>
  );
}
