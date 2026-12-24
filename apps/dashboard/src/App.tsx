import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type {
  InspectionPayload,
  InspectionStage,
  PolicyPresetName,
  VexGuardPolicy,
} from '@vexguard/core';
import { AgentGuardTab } from './components/AgentGuardTab.js';
import { DlpVaultTab } from './components/DlpVaultTab.js';
import { MonitorTab } from './components/MonitorTab.js';
import { QuickTestTab } from './components/QuickTestTab.js';
import { SetupTab } from './components/SetupTab.js';
import { TopBar, type NavTab } from './components/TopBar.js';
import {
  DashboardRuntime,
  type RuntimeMode,
  type TelemetryEvent,
} from './runtime.js';

const POLICY_LABELS: Record<string, string> = {
  'preset:permissive': 'Relaxed',
  'preset:balanced': 'Recommended',
  'preset:strict': 'Maximum',
  'preset:audit-only': 'Watch Only',
};

export function App() {
  const runtimeRef = useRef<DashboardRuntime | null>(null);
  if (!runtimeRef.current) {
    runtimeRef.current = new DashboardRuntime();
  }
  const runtime = runtimeRef.current;

  const [activeTab, setActiveTab] = useState<NavTab>('quick-test');
  const [mode, setMode] = useState<RuntimeMode>('local');
  const [proxyUrl, setProxyUrl] = useState('http://127.0.0.1:8787');
  const [proxyStatus, setProxyStatus] = useState<'connected' | 'disconnected' | 'local'>('local');
  const [policy, setPolicy] = useState<VexGuardPolicy>(() => runtime.getPolicy());
  const [events, setEvents] = useState<TelemetryEvent[]>([]);

  useEffect(() => {
    if (mode !== 'proxy') {
      setProxyStatus('local');
      setEvents(runtime.getLocalEvents());
      setPolicy(runtime.getPolicy());
      return;
    }

    let cancelled = false;
    const base = proxyUrl.replace(/\/+$/, '');

    const hydrate = async () => {
      try {
        const [evRes, polRes] = await Promise.all([
          fetch(`${base}/_vexguard/events?limit=60`),
          fetch(`${base}/_vexguard/policy`),
        ]);
        if (!evRes.ok || !polRes.ok) throw new Error('Proxy unavailable');
        const evJson = (await evRes.json()) as { events: TelemetryEvent[] };
        const polJson = (await polRes.json()) as { policy: VexGuardPolicy };
        if (!cancelled) {
          setEvents(evJson.events);
          setPolicy(polJson.policy);
          setProxyStatus('connected');
        }
      } catch {
        if (!cancelled) {
          setProxyStatus('disconnected');
        }
      }
    };

    void hydrate();

    const source = new EventSource(`${base}/_vexguard/stream`);
    source.addEventListener('connected', () => {
      if (!cancelled) setProxyStatus('connected');
    });
    source.addEventListener('audit', (evt) => {
      try {
        const record = JSON.parse((evt as MessageEvent).data as string) as TelemetryEvent;
        if (!cancelled) {
          setEvents((prev) => [record, ...prev].slice(0, 200));
        }
      } catch {
        // Ignore malformed frame
      }
    });
    source.onerror = () => {
      if (!cancelled) setProxyStatus('disconnected');
    };

    return () => {
      cancelled = true;
      source.close();
    };
  }, [mode, proxyUrl, runtime]);

  const stats = useMemo(() => runtime.computeStats(events), [events, runtime]);

  const handleInspect = useCallback(
    async (stage: InspectionStage, payload: InspectionPayload) => {
      const { verdict } = await runtime.inspect(mode, proxyUrl, stage, payload);
      if (mode === 'local') {
        setEvents(runtime.getLocalEvents());
      }
      return verdict;
    },
    [mode, proxyUrl, runtime],
  );

  const handleClearEvents = useCallback(() => {
    if (mode === 'proxy') {
      void fetch(`${proxyUrl.replace(/\/+$/, '')}/_vexguard/events`, { method: 'DELETE' });
      setEvents([]);
    } else {
      runtime.clearLocalEvents();
      setEvents([]);
    }
  }, [mode, proxyUrl, runtime]);

  const handleApplyPolicy = useCallback(
    async (preset: PolicyPresetName) => {
      if (mode === 'proxy') {
        const res = await fetch(`${proxyUrl.replace(/\/+$/, '')}/_vexguard/policy`, {
          method: 'PUT',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ preset }),
        });
        if (res.ok) {
          const json = (await res.json()) as { policy: VexGuardPolicy };
          setPolicy(json.policy);
        }
      } else {
        const updated = runtime.setLocalPolicy(preset);
        setPolicy(updated);
      }
    },
    [mode, proxyUrl, runtime],
  );

  const policyLabel = POLICY_LABELS[policy.id] ?? policy.name;

  return (
    <>
      <TopBar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        mode={mode}
        proxyStatus={proxyStatus}
        policyLabel={policyLabel}
        blockedCount={stats.blockedRequests}
        onQuickToggleMode={() => setActiveTab('monitor')}
      />

      <main className="page-wrap">
        {activeTab === 'quick-test' && (
          <QuickTestTab
            onRunInspect={handleInspect}
            onRedactPreview={(text) => runtime.redactPreview(text)}
          />
        )}
        {activeTab === 'secrets' && <DlpVaultTab />}
        {activeTab === 'agent-guard' && (
          <AgentGuardTab
            onRunInspect={handleInspect}
            onAuditMcp={(tools) => runtime.auditMcp(tools)}
          />
        )}
        {activeTab === 'monitor' && (
          <MonitorTab
            stats={stats}
            events={events}
            policy={policy}
            mode={mode}
            proxyUrl={proxyUrl}
            onModeChange={setMode}
            onProxyUrlChange={setProxyUrl}
            onApplyPolicy={handleApplyPolicy}
            onRunInspect={handleInspect}
            onAuditMcp={(tools) => runtime.auditMcp(tools)}
            onClearEvents={handleClearEvents}
          />
        )}
        {activeTab === 'setup' && <SetupTab />}
      </main>
    </>
  );
}
