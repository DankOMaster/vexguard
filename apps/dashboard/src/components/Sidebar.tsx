import type { RuntimeMode } from '../runtime.js';

export type NavTab = 'quick-test' | 'secrets' | 'agent-guard' | 'monitor';

interface SidebarProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  mode: RuntimeMode;
  proxyUrl: string;
  proxyStatus: 'connected' | 'disconnected' | 'local';
  policyLabel: string;
  blockedCount: number;
  onModeChange: (mode: RuntimeMode) => void;
  onProxyUrlChange: (url: string) => void;
}

const NAV_ITEMS: ReadonlyArray<{ id: NavTab; label: string; hint: string }> = [
  { id: 'quick-test', label: 'Quick Test', hint: 'Check any prompt or attack' },
  { id: 'secrets', label: 'Hide Secrets', hint: 'Mask keys, emails & cards' },
  { id: 'agent-guard', label: 'Agent & MCP Guard', hint: 'Check AI tools & actions' },
  { id: 'monitor', label: 'Monitor & Settings', hint: 'Live log, health check & level' },
];

export function Sidebar(props: SidebarProps) {
  return (
    <aside className="sidebar" aria-label="VexGuard Navigation">
      <div className="brand-row">
        <img
          src="/vexguard-logo.jpg"
          alt="VexGuard Logo"
          className="brand-logo"
          width={40}
          height={40}
        />
        <div>
          <div className="brand-title">VEXGUARD</div>
          <div className="brand-sub">AI Security Shield</div>
        </div>
      </div>

      <nav className="nav-list" aria-label="Primary Views">
        {NAV_ITEMS.map((item) => (
          <button
            key={item.id}
            type="button"
            className="nav-btn"
            style={{ flexDirection: 'column', alignItems: 'flex-start', gap: 2 }}
            aria-current={props.activeTab === item.id ? 'page' : undefined}
            onClick={() => props.onSelectTab(item.id)}
          >
            <span
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                width: '100%',
              }}
            >
              <span>{item.label}</span>
              {item.id === 'monitor' && props.blockedCount > 0 && (
                <span className="nav-tag">{props.blockedCount} blocked</span>
              )}
            </span>
            <span style={{ fontSize: 11.5, color: 'var(--text-muted)', fontWeight: 400 }}>
              {item.hint}
            </span>
          </button>
        ))}
      </nav>

      <div className="conn-panel">
        <div className="status-pill">
          <span
            className={`dot ${
              props.proxyStatus === 'connected'
                ? 'dot-live'
                : props.proxyStatus === 'disconnected'
                  ? 'dot-err'
                  : 'dot-local'
            }`}
          />
          <span>
            {props.proxyStatus === 'connected'
              ? 'Connected to Live Proxy'
              : props.proxyStatus === 'disconnected'
                ? 'Proxy Not Running'
                : 'Built-in Demo Mode'}
          </span>
        </div>

        <p style={{ margin: 0, fontSize: 11.5, color: 'var(--text-muted)', lineHeight: 1.4 }}>
          {props.mode === 'local'
            ? 'Running directly in your browser — no server setup needed.'
            : 'Streaming live events from your local vexguard proxy.'}
        </p>

        <div className="chip-row">
          <button
            type="button"
            className={`chip ${props.mode === 'local' ? 'chip-active' : ''}`}
            onClick={() => props.onModeChange('local')}
          >
            Built-in
          </button>
          <button
            type="button"
            className={`chip ${props.mode === 'proxy' ? 'chip-active' : ''}`}
            onClick={() => props.onModeChange('proxy')}
          >
            Live Proxy
          </button>
        </div>

        {props.mode === 'proxy' && (
          <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
            <span className="mono" style={{ fontSize: 10, color: 'var(--text-muted)' }}>
              PROXY ADDRESS
            </span>
            <input
              className="input"
              value={props.proxyUrl}
              onChange={(e) => props.onProxyUrlChange(e.target.value)}
              placeholder="http://127.0.0.1:8787"
            />
          </label>
        )}

        <div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
          Protection Level:{' '}
          <strong style={{ color: '#6ee7b7' }}>{props.policyLabel}</strong>
        </div>
      </div>
    </aside>
  );
}
