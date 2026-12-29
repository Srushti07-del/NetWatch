import { useState } from 'react'
import { Bell, Monitor, Server, Copy, Check } from 'lucide-react'
import { CaptureControls } from '../components/Capture'
import { API_BASE_URL, IS_DEMO_MODE } from '../services/api'
import './Settings.css'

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

function readSettings(): LocalSettings {
  try {
    const saved = JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}')
    return {
      tableDensity: saved?.tableDensity === 'compact' ? 'compact' : 'comfortable',
      notifications: { ...DEFAULT_SETTINGS.notifications, ...saved?.notifications },
    }
  } catch {
    return DEFAULT_SETTINGS
  }
}

export function SettingsPage() {
  const [saved, setSaved] = useState(readSettings)
  const [draft, setDraft] = useState(saved)
  const [message, setMessage] = useState('')
  const [copyLabel, setCopyLabel] = useState('Copy address')
  const dirty = JSON.stringify(draft) !== JSON.stringify(saved)
  const endpoint = API_BASE_URL || window.location.origin

  function save() {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(draft))
      setSaved(draft)
      document.body.dataset.density = draft.tableDensity
      window.dispatchEvent(new Event('capture-change'))
      setMessage('Preferences saved in this browser.')
    } catch {
      setMessage('Could not save preferences. Check browser storage permissions.')
    }
  }

  async function copyAddress() {
    try {
      await navigator.clipboard.writeText(endpoint)
      setCopyLabel('Copied')
    } catch {
      setCopyLabel('Select the address to copy it manually')
    }
  }

  return <div className="preferences">
    {IS_DEMO_MODE ? <p>Switch to API mode to configure packet capture.</p> : <CaptureControls />}
    <div className="preference-grid">
      <section>
        <h3><Bell size={18}/>Alert badge</h3>
        <p>Choose which alerts count toward the bell in the header.</p>
        {(['enabled','critical','high','medium'] as const).map(key =>
          <label className="preference-row" key={key}>
            {key === 'enabled' ? 'Show alert count' : key[0].toUpperCase() + key.slice(1)}
            <input type="checkbox" role="switch" checked={draft.notifications[key]}
              disabled={key !== 'enabled' && !draft.notifications.enabled}
              onChange={event => {
                setMessage('')
                setDraft({...draft, notifications:{...draft.notifications, [key]:event.target.checked}})
              }}/>
          </label>)}
      </section>
      <div className="preference-stack">
        <section>
          <h3><Monitor size={18}/>Table spacing</h3>
          <div className="density-picker">
            {(['comfortable','compact'] as const).map(value =>
              <button key={value} aria-pressed={draft.tableDensity === value}
                onClick={() => {setMessage(''); setDraft({...draft,tableDensity:value})}}>
                {value === 'compact' ? 'Compact' : 'Comfortable'}
              </button>)}
          </div>
        </section>
        <section>
          <h3><Server size={18}/>API connection</h3>
          <div className="endpoint"><code>{IS_DEMO_MODE ? 'Demo data' : endpoint}</code>
            {!IS_DEMO_MODE && <button type="button" onClick={copyAddress}>
              {copyLabel === 'Copied' ? <Check size={14}/> : <Copy size={14}/>}{copyLabel}
            </button>}
          </div>
        </section>
      </div>
    </div>
    <footer>
      <span role="status">{dirty && !message ? 'Unsaved preferences' : message}</span>
      <button disabled={!dirty} onClick={() => {setDraft(saved); setMessage('')}}>Discard changes</button>
      <button className="primary" disabled={!dirty} onClick={save}>Save preferences</button>
    </footer>
  </div>
}
