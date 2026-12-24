import type { ReactNode } from 'react';
import type { RuntimeMode } from '../runtime.js';
import {
  ActivityIcon,
  CpuIcon,
  EyeOffIcon,
  ShieldIcon,
  TerminalIcon,
} from './Icons.js';

export type NavTab = 'quick-test' | 'secrets' | 'agent-guard' | 'monitor' | 'setup';

interface TopBarProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  mode: RuntimeMode;
  proxyStatus: 'connected' | 'disconnected' | 'local';
  policyLabel: string;
  blockedCount: number;
  onQuickToggleMode: () => void;
}

export function TopBar(props: TopBarProps) {
  const navItems: Array<{
    id: NavTab;
    label: string;
    icon: ReactNode;
    badge?: number;
  }> = [
    { id: 'quick-test', label: 'Test Shield', icon: <ShieldIcon size={15} /> },
    { id: 'secrets', label: 'Mask Secrets', icon: <EyeOffIcon size={15} /> },
    { id: 'agent-guard', label: 'Agent Guard', icon: <CpuIcon size={15} /> },
    {
      id: 'monitor',
      label: 'Live Monitor',
      icon: <ActivityIcon size={15} />,
      badge: props.blockedCount > 0 ? props.blockedCount : undefined,
    },
    { id: 'setup', label: 'How to Use', icon: <TerminalIcon size={15} /> },
  ];

  const dotClass =
    props.proxyStatus === 'connected'
      ? 'ok'
      : props.proxyStatus === 'disconnected'
        ? 'err'
        : 'local';

  const engineLabel =
    props.proxyStatus === 'connected'
      ? 'Proxy Live'
      : props.proxyStatus === 'disconnected'
        ? 'Proxy Offline'
        : 'Built-in Engine';

  return (
    <header className="topbar">
      <div className="topbar-inner">
        <div className="brand-cluster">
          <img
            src="/vexguard-logo.jpg"
            alt="VexGuard Logo"
            className="brand-mark"
            width={34}
            height={34}
          />
          <div>
            <div className="brand-name">VEXGUARD</div>
            <div className="brand-meta">AI SECURITY · {props.policyLabel.toUpperCase()}</div>
          </div>
        </div>

        <nav className="nav-pills" aria-label="Main Navigation">
          {navItems.map((item) => (
            <button
              key={item.id}
              type="button"
              className="nav-pill"
              aria-current={props.activeTab === item.id ? 'page' : undefined}
              onClick={() => props.onSelectTab(item.id)}
            >
              {item.icon}
              <span>{item.label}</span>
              {item.badge !== undefined && <span className="nav-count">{item.badge}</span>}
            </button>
          ))}
        </nav>

        <div className="status-cluster">
          <button
            type="button"
            className="engine-badge"
            onClick={props.onQuickToggleMode}
            title="Switch between Built-in Browser Engine and Live Local Proxy"
          >
            <span className={`pulse-dot ${dotClass}`} />
            <span>{engineLabel}</span>
          </button>
        </div>
      </div>
    </header>
  );
}
