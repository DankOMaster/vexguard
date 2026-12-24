import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  ENGINE_VERSION,
  type Action,
  type Finding,
  type InspectionRequest,
  type PartialPolicy,
  type PolicyPresetName,
  type VexGuardEngine,
} from '@vexguard/core';
import { createShieldEngine, DlpVault } from '@vexguard/analyzers';
import {
  AgentFirewall,
  auditMcpTools,
  type McpToolDefinition,
} from '@vexguard/firewall';
import { AuditStore } from './audit-store.js';
import { CircuitBreaker } from './circuit-breaker.js';
import {
  extractProviderResponse,
  extractRequestMessages,
  redactProviderRequestBody,
  rehydrateProviderResponse,
  resolveProviderRoute,
} from './providers.js';
import { parseSseDataLine, StreamingTokenRehydrator } from './stream-guard.js';
import type {
  AuditEventRecord,
  ProviderName,
  ProviderUpstreamConfig,
  ProxyServerOptions,
} from './types.js';

const DEFAULT_UPSTREAMS: Record<ProviderName, ProviderUpstreamConfig> = {
  openai: { baseUrl: 'https://api.openai.com' },
  anthropic: { baseUrl: 'https://api.anthropic.com' },
  ollama: { baseUrl: 'http://127.0.0.1:11434' },
  custom: { baseUrl: 'http://127.0.0.1:8000' },
};

const MAX_BODY_BYTES = 10 * 1024 * 1024; // 10 MB

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;

  for await (const chunk of req) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk) : (chunk as Buffer);
    total += buf.length;
    if (total > MAX_BODY_BYTES) {
      throw new Error('Request payload exceeds 10MB limit');
    }
    chunks.push(buf);
  }

  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  const parsed = JSON.parse(raw) as unknown;
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('Request JSON body must be an object');
  }
  return parsed as Record<string, unknown>;
}

function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  extraHeaders: Record<string, string> = {},
): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': String(Buffer.byteLength(payload)),
    ...extraHeaders,
  });
  res.end(payload);
}

/**
 * Drop-in OpenAI / Anthropic / Ollama HTTP & SSE Streaming AI Security Proxy
 * with reversible DLP tokenization, live agent tool-call firewalling, circuit breakers,
 * SQLite forensic audit logging, and real-time Management/Dashboard API.
 */
export class VexGuardProxyServer {
  private readonly host: string;
  private readonly port: number;
  private readonly engine: VexGuardEngine;
  private readonly firewall: AgentFirewall;
  private readonly auditStore: AuditStore;
  private readonly circuitBreaker: CircuitBreaker;
  private readonly upstreams: Record<ProviderName, ProviderUpstreamConfig>;
  private readonly dlpMode: 'tokenize' | 'inspect-only';
  private readonly rehydrateCategories: Array<'dlp.secret' | 'dlp.pii' | 'dlp.proprietary'>;
  private readonly inspectOutputs: boolean;
  private readonly firewallToolCalls: boolean;
  private readonly fetchImpl: typeof globalThis.fetch;
  private readonly enableCors: boolean;

  private server: Server | null = null;
  private readonly sseClients = new Set<ServerResponse>();
  private readonly startedAt = Date.now();

  constructor(options: ProxyServerOptions = {}) {
    this.host = options.host ?? '127.0.0.1';
    this.port = options.port ?? 8787;
    this.engine = createShieldEngine({
      policy: options.policy ?? 'balanced',
      basePreset: options.basePreset,
      analyzers: options.analyzers,
    });
    this.firewall = new AgentFirewall({
      firewallPolicy: options.firewallPolicy,
    });
    this.auditStore = new AuditStore(options.audit);
    this.circuitBreaker = new CircuitBreaker(options.circuitBreaker);
    this.upstreams = {
      openai: { ...DEFAULT_UPSTREAMS.openai, ...options.upstreams?.openai },
      anthropic: { ...DEFAULT_UPSTREAMS.anthropic, ...options.upstreams?.anthropic },
      ollama: { ...DEFAULT_UPSTREAMS.ollama, ...options.upstreams?.ollama },
      custom: { ...DEFAULT_UPSTREAMS.custom, ...options.upstreams?.custom },
    };
    this.dlpMode = options.dlpMode ?? 'tokenize';
    this.rehydrateCategories = options.rehydrateCategories ?? ['dlp.pii'];
    this.inspectOutputs = options.inspectOutputs ?? true;
    this.firewallToolCalls = options.firewallToolCalls ?? true;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.enableCors = options.enableCors ?? true;
  }

  getEngine(): VexGuardEngine {
    return this.engine;
  }

  getFirewall(): AgentFirewall {
    return this.firewall;
  }

  getAuditStore(): AuditStore {
    return this.auditStore;
  }

  getAddress(): { host: string; port: number; url: string } | null {
    if (!this.server) return null;
    const addr = this.server.address() as AddressInfo | null;
    if (!addr) return null;
    const host = addr.address === '::' || addr.address === '0.0.0.0' ? '127.0.0.1' : addr.address;
    return { host, port: addr.port, url: `http://${host}:${addr.port}` };
  }

  async start(): Promise<{ host: string; port: number; url: string }> {
    if (this.server) {
      return this.getAddress()!;
    }
    this.server = createServer((req, res) => {
      void this.handleRequest(req, res);
    });

    await new Promise<void>((resolve, reject) => {
      this.server!.once('error', reject);
      this.server!.listen(this.port, this.host, () => resolve());
    });

    return this.getAddress()!;
  }

  async stop(): Promise<void> {
    for (const client of this.sseClients) {
      try {
        client.end();
      } catch {
        // Ignore already-closed clients
      }
    }
    this.sseClients.clear();

    if (this.server) {
      await new Promise<void>((resolve) => {
        this.server!.close(() => resolve());
      });
      this.server = null;
    }
    this.auditStore.close();
  }

  private recordAndBroadcast(
    event: Parameters<AuditStore['record']>[0],
  ): AuditEventRecord {
    const saved = this.auditStore.record(event);
    const frame = `event: audit\ndata: ${JSON.stringify(saved)}\n\n`;
    for (const client of this.sseClients) {
      try {
        client.write(frame);
      } catch {
        this.sseClients.delete(client);
      }
    }
    return saved;
  }

  private applyCors(res: ServerResponse): void {
    if (!this.enableCors) return;
    res.setHeader('access-control-allow-origin', '*');
    res.setHeader('access-control-allow-methods', 'GET, POST, PUT, DELETE, OPTIONS');
    res.setHeader(
      'access-control-allow-headers',
      'content-type, authorization, x-api-key, anthropic-version, x-vexguard-client',
    );
    res.setHeader(
      'access-control-expose-headers',
      'x-vexguard-trace-id, x-vexguard-action, x-vexguard-risk-score, x-vexguard-redacted-count',
    );
  }

  async handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    this.applyCors(res);

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    const url = new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`);
    const pathname = url.pathname;

    try {
      // ─── Built-In VexGuard Management & Telemetry API ───────────────────────
      if (pathname.startsWith('/_vexguard/')) {
        await this.handleManagementRoute(req, res, url);
        return;
      }

      // ─── Drop-In AI Provider Proxy Routes ───────────────────────────────────
      const route = resolveProviderRoute(pathname);
      if (route && req.method === 'POST') {
        await this.handleProxyRoute(req, res, route.provider, route.upstreamPath);
        return;
      }

      sendJson(res, 404, {
        error: {
          type: 'vexguard_not_found',
          message: `Route "${req.method} ${pathname}" not handled by VexGuard Proxy.`,
        },
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      sendJson(res, 500, {
        error: {
          type: 'vexguard_internal_error',
          message,
        },
      });
    }
  }

  private async handleManagementRoute(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
  ): Promise<void> {
    const pathname = url.pathname;

    if (pathname === '/_vexguard/health' && req.method === 'GET') {
      sendJson(res, 200, {
        status: 'ok',
        engineVersion: ENGINE_VERSION,
        policyId: this.engine.getPolicy().id,
        dlpMode: this.dlpMode,
        auditBackend: this.auditStore.backend,
        uptimeMs: Date.now() - this.startedAt,
      });
      return;
    }

    if (pathname === '/_vexguard/stats' && req.method === 'GET') {
      sendJson(res, 200, this.auditStore.getStats());
      return;
    }

    if (pathname === '/_vexguard/events' && req.method === 'GET') {
      const limit = Number(url.searchParams.get('limit') ?? 50);
      const offset = Number(url.searchParams.get('offset') ?? 0);
      const action = (url.searchParams.get('action') ?? undefined) as Action | undefined;
      const severity = (url.searchParams.get('severity') ?? undefined) as
        | AuditEventRecord['severity']
        | undefined;
      const stage = (url.searchParams.get('stage') ?? undefined) as
        | AuditEventRecord['stage']
        | undefined;
      const onlyBlocked = url.searchParams.get('onlyBlocked') === 'true';
      const search = url.searchParams.get('search') ?? undefined;

      const events = this.auditStore.query({
        limit,
        offset,
        action,
        severity,
        stage,
        onlyBlocked,
        search,
      });
      sendJson(res, 200, { events, count: events.length });
      return;
    }

    if (pathname === '/_vexguard/events' && req.method === 'DELETE') {
      this.auditStore.clear();
      sendJson(res, 200, { cleared: true });
      return;
    }

    if (pathname.startsWith('/_vexguard/events/') && req.method === 'GET') {
      const traceId = decodeURIComponent(pathname.slice('/_vexguard/events/'.length));
      const events = this.auditStore.getByTraceId(traceId);
      sendJson(res, 200, { traceId, events });
      return;
    }

    if (pathname === '/_vexguard/stream' && req.method === 'GET') {
      res.writeHead(200, {
        'content-type': 'text/event-stream; charset=utf-8',
        'cache-control': 'no-cache, no-transform',
        connection: 'keep-alive',
      });
      res.write(`event: connected\ndata: ${JSON.stringify({ ts: new Date().toISOString() })}\n\n`);
      this.sseClients.add(res);
      req.on('close', () => {
        this.sseClients.delete(res);
      });
      return;
    }

    if (pathname === '/_vexguard/policy' && req.method === 'GET') {
      sendJson(res, 200, {
        policy: this.engine.getPolicy(),
        firewallPolicy: this.firewall.getPolicy(),
      });
      return;
    }

    if (pathname === '/_vexguard/policy' && req.method === 'PUT') {
      const body = await readJsonBody(req);
      const preset = body['preset'] as PolicyPresetName | undefined;
      const overrides = body['policy'] as PartialPolicy | undefined;
      if (preset && overrides) {
        this.engine.setPolicy(overrides, preset);
      } else if (preset) {
        this.engine.setPolicy(preset);
      } else if (overrides) {
        this.engine.setPolicy(overrides);
      } else {
        sendJson(res, 400, { error: 'Expected "preset" or "policy" in request body' });
        return;
      }
      sendJson(res, 200, { policy: this.engine.getPolicy() });
      return;
    }

    if (pathname === '/_vexguard/inspect' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const stage = (body['stage'] as InspectionRequest['stage']) ?? 'input';
      const payload = (body['payload'] as InspectionRequest['payload']) ?? {
        text: typeof body['text'] === 'string' ? body['text'] : undefined,
      };
      const recordAudit = body['recordAudit'] !== false;

      const verdict =
        stage === 'tool_call' && payload.toolCall
          ? (await this.firewall.authorizeToolCall(payload.toolCall)).verdict
          : await this.engine.inspect({ stage, payload });

      if (recordAudit) {
        this.recordAndBroadcast({
          traceId: verdict.traceId,
          timestamp: verdict.timestamp,
          provider: 'playground',
          model: 'direct-inspect',
          stage: verdict.stage,
          endpoint: '/_vexguard/inspect',
          clientId: String(req.headers['x-vexguard-client'] ?? 'playground'),
          allowed: verdict.allowed,
          action: verdict.action,
          riskScore: verdict.riskScore,
          severity: verdict.severity,
          findingCount: verdict.findings.length,
          redactedCount: 0,
          durationMs: verdict.durationMs,
          findings: verdict.findings,
        });
      }

      sendJson(res, 200, verdict);
      return;
    }

    if (pathname === '/_vexguard/redact' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const text = typeof body['text'] === 'string' ? body['text'] : '';
      const vault = new DlpVault();
      const result = vault.redact(text);
      const sampleRehydrated = vault.rehydrate(result.redactedText, {
        allowedCategories: this.rehydrateCategories,
      });
      sendJson(res, 200, {
        redactedText: result.redactedText,
        rehydratedPiiOnly: sampleRehydrated,
        detections: result.detections,
        auditSummary: vault.getAuditSummary(),
      });
      return;
    }

    if (pathname === '/_vexguard/audit-mcp' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const tools = Array.isArray(body['tools'])
        ? (body['tools'] as McpToolDefinition[])
        : [];
      const report = auditMcpTools(tools);
      sendJson(res, 200, report);
      return;
    }

    sendJson(res, 404, { error: `Unknown management route: ${req.method} ${pathname}` });
  }

  private async handleProxyRoute(
    req: IncomingMessage,
    res: ServerResponse,
    provider: ProviderName,
    upstreamPath: string,
  ): Promise<void> {
    const body = await readJsonBody(req);
    const model = typeof body['model'] === 'string' ? body['model'] : 'unknown';
    const clientId = String(
      req.headers['x-vexguard-client'] ?? req.socket.remoteAddress ?? 'local',
    );
    const messages = extractRequestMessages(provider, body);
    const promptFingerprintText = messages.map((m) => `${m.role}:${m.content}`).join('\n');

    // 1. OWASP LLM10 Circuit Breaker (Rate / Token Budget / Runaway Loop)
    const cb = this.circuitBreaker.checkAndRecord(clientId, promptFingerprintText);
    if (!cb.allowed) {
      const traceId = `trc_cb_${Date.now().toString(36)}`;
      this.recordAndBroadcast({
        traceId,
        timestamp: new Date().toISOString(),
        provider,
        model,
        stage: 'input',
        endpoint: upstreamPath,
        clientId,
        allowed: false,
        action: 'block',
        riskScore: 85,
        severity: 'high',
        findingCount: 1,
        redactedCount: 0,
        durationMs: 0,
        findings: [
          {
            id: `fnd_cb_${Date.now()}`,
            ruleId: `VG-CB-${(cb.reason ?? 'limit').toUpperCase()}`,
            analyzerId: 'proxy.circuit-breaker',
            category: 'agent.excessive_agency',
            severity: 'high',
            confidence: 1,
            title: `Circuit Breaker Tripped (${cb.reason})`,
            description: cb.message ?? 'Request rejected by VexGuard circuit breaker.',
            trustLevel: 'user',
            owaspRef: 'LLM10:2025',
            recommendedAction: 'block',
          },
        ],
      });

      sendJson(
        res,
        429,
        {
          error: {
            type: 'vexguard_circuit_breaker',
            code: cb.reason,
            message: cb.message,
            traceId,
          },
        },
        {
          'retry-after': String(cb.retryAfterSec ?? 30),
          'x-vexguard-trace-id': traceId,
          'x-vexguard-action': 'block',
        },
      );
      return;
    }

    // 2. Input Inspection (Prompt Injection, Jailbreak, Evasion, DLP)
    const inputVerdict = await this.engine.inspectMessages(messages, {
      metadata: { provider, model, tags: [upstreamPath] },
    });

    if (!inputVerdict.allowed) {
      this.recordAndBroadcast({
        traceId: inputVerdict.traceId,
        timestamp: inputVerdict.timestamp,
        provider,
        model,
        stage: 'input',
        endpoint: upstreamPath,
        clientId,
        allowed: false,
        action: inputVerdict.action,
        riskScore: inputVerdict.riskScore,
        severity: inputVerdict.severity,
        findingCount: inputVerdict.findings.length,
        redactedCount: 0,
        durationMs: inputVerdict.durationMs,
        findings: inputVerdict.findings,
      });

      sendJson(
        res,
        403,
        {
          error: {
            type: 'vexguard_security_block',
            message: `Blocked by VexGuard (${inputVerdict.findings[0]?.title ?? 'Security policy violation'})`,
            traceId: inputVerdict.traceId,
            action: inputVerdict.action,
            riskScore: inputVerdict.riskScore,
            severity: inputVerdict.severity,
            findings: inputVerdict.findings.map((f) => ({
              ruleId: f.ruleId,
              category: f.category,
              severity: f.severity,
              title: f.title,
              owaspRef: f.owaspRef,
            })),
          },
        },
        {
          'x-vexguard-trace-id': inputVerdict.traceId,
          'x-vexguard-action': inputVerdict.action,
          'x-vexguard-risk-score': String(inputVerdict.riskScore),
        },
      );
      return;
    }

    // 3. Reversible DLP Tokenization on Outbound Body
    const vault = new DlpVault();
    let outboundBody = body;
    let redactedCount = 0;

    if (this.dlpMode === 'tokenize') {
      const redacted = redactProviderRequestBody(body, vault);
      outboundBody = redacted.body;
      redactedCount = redacted.detections.length;
    }

    this.recordAndBroadcast({
      traceId: inputVerdict.traceId,
      timestamp: inputVerdict.timestamp,
      provider,
      model,
      stage: 'input',
      endpoint: upstreamPath,
      clientId,
      allowed: true,
      action: redactedCount > 0 ? 'redact' : inputVerdict.action,
      riskScore: inputVerdict.riskScore,
      severity: inputVerdict.severity,
      findingCount: inputVerdict.findings.length,
      redactedCount,
      durationMs: inputVerdict.durationMs,
      findings: inputVerdict.findings,
      metadata: redactedCount > 0 ? { dlpVaultSummary: vault.getAuditSummary() } : undefined,
    });

    // 4. Forward Request Upstream
    const upstreamCfg = this.upstreams[provider];
    const targetUrl = `${upstreamCfg.baseUrl.replace(/\/+$/, '')}${upstreamPath}`;
    const forwardHeaders: Record<string, string> = {
      'content-type': 'application/json',
      ...(upstreamCfg.headers ?? {}),
    };

    const passHeaders = ['authorization', 'x-api-key', 'anthropic-version', 'openai-organization'];
    for (const h of passHeaders) {
      const val = req.headers[h];
      if (typeof val === 'string' && val.length > 0) {
        forwardHeaders[h] = val;
      }
    }
    if (upstreamCfg.apiKey) {
      if (provider === 'anthropic' && !forwardHeaders['x-api-key']) {
        forwardHeaders['x-api-key'] = upstreamCfg.apiKey;
      } else if (provider !== 'anthropic' && !forwardHeaders['authorization']) {
        forwardHeaders['authorization'] = `Bearer ${upstreamCfg.apiKey}`;
      }
    }

    const upstreamRes = await this.fetchImpl(targetUrl, {
      method: 'POST',
      headers: forwardHeaders,
      body: JSON.stringify(outboundBody),
    });

    const contentType = upstreamRes.headers.get('content-type') ?? 'application/json';
    const securityHeaders: Record<string, string> = {
      'x-vexguard-trace-id': inputVerdict.traceId,
      'x-vexguard-action': redactedCount > 0 ? 'redact' : inputVerdict.action,
      'x-vexguard-risk-score': String(inputVerdict.riskScore),
      'x-vexguard-redacted-count': String(redactedCount),
    };

    // Pass through non-2xx upstream errors cleanly
    if (!upstreamRes.ok) {
      const errText = await upstreamRes.text();
      res.writeHead(upstreamRes.status, {
        'content-type': contentType,
        ...securityHeaders,
      });
      res.end(errText);
      return;
    }

    // 5A. Streaming SSE Response Handling with Token-Boundary DLP Rehydration + Post-Stream Audit
    if (contentType.includes('text/event-stream') && upstreamRes.body) {
      res.writeHead(200, {
        'content-type': 'text/event-stream; charset=utf-8',
        'cache-control': 'no-cache, no-transform',
        connection: 'keep-alive',
        ...securityHeaders,
      });

      const rehydrator = new StreamingTokenRehydrator(vault, this.rehydrateCategories);
      const reader = upstreamRes.body.getReader();
      const decoder = new TextDecoder();
      let lineBuf = '';
      let accumulatedOutput = '';

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        lineBuf += decoder.decode(value, { stream: true });

        const lines = lineBuf.split('\n');
        lineBuf = lines.pop() ?? '';

        for (const rawLine of lines) {
          const line = rawLine.replace(/\r$/, '');
          if (line.startsWith('data:')) {
            const dataPayload = line.slice(5).trim();
            const parsed = parseSseDataLine(provider, dataPayload);
            if (parsed?.textDelta !== undefined && parsed.rewriteEvent) {
              const restored = rehydrator.push(parsed.textDelta);
              accumulatedOutput += restored;
              if (restored.length > 0) {
                res.write(`data: ${parsed.rewriteEvent(restored)}\n`);
              }
              continue;
            }
          }
          res.write(`${line}\n`);
        }
      }

      const trailing = rehydrator.flush();
      if (trailing.length > 0) {
        accumulatedOutput += trailing;
        const syntheticChunk =
          provider === 'anthropic'
            ? JSON.stringify({
                type: 'content_block_delta',
                delta: { type: 'text_delta', text: trailing },
              })
            : JSON.stringify({
                choices: [{ index: 0, delta: { content: trailing } }],
              });
        res.write(`data: ${syntheticChunk}\n\n`);
      }

      if (lineBuf.length > 0) {
        res.write(lineBuf);
      }
      res.end();

      // Run post-stream output audit asynchronously
      if (this.inspectOutputs && accumulatedOutput.length > 0) {
        const outVerdict = await this.engine.inspectOutput(accumulatedOutput, {
          metadata: { traceId: inputVerdict.traceId, provider, model },
        });
        if (outVerdict.findings.length > 0) {
          this.recordAndBroadcast({
            traceId: inputVerdict.traceId,
            timestamp: outVerdict.timestamp,
            provider,
            model,
            stage: 'output',
            endpoint: upstreamPath,
            clientId,
            allowed: outVerdict.allowed,
            action: outVerdict.action,
            riskScore: outVerdict.riskScore,
            severity: outVerdict.severity,
            findingCount: outVerdict.findings.length,
            redactedCount: 0,
            durationMs: outVerdict.durationMs,
            findings: outVerdict.findings,
            metadata: { streamed: true },
          });
        }
      }
      return;
    }

    // 5B. Non-Streaming JSON Response Handling (Tool-Call Firewall + Output Safety + DLP Rehydration)
    const rawJson = (await upstreamRes.json()) as Record<string, unknown>;
    const extracted = extractProviderResponse(provider, rawJson);

    // 5B.1 Firewall every proposed agent tool_call / tool_use BEFORE returning to client
    if (this.firewallToolCalls && extracted.toolCalls.length > 0) {
      for (const tc of extracted.toolCalls) {
        const auth = await this.firewall.authorizeToolCall(tc, {
          traceId: inputVerdict.traceId,
          provider,
          model,
        });
        if (!auth.allowed) {
          this.recordAndBroadcast({
            traceId: inputVerdict.traceId,
            timestamp: auth.verdict.timestamp,
            provider,
            model,
            stage: 'tool_call',
            endpoint: upstreamPath,
            clientId,
            allowed: false,
            action: auth.action,
            riskScore: auth.verdict.riskScore,
            severity: auth.verdict.severity,
            findingCount: auth.verdict.findings.length,
            redactedCount: 0,
            durationMs: auth.verdict.durationMs,
            findings: auth.verdict.findings,
            metadata: { blockedTool: tc.name },
          });

          sendJson(
            res,
            403,
            {
              error: {
                type: 'vexguard_tool_firewall_block',
                message: `Agent tool call "${tc.name}" blocked by VexGuard Firewall (${auth.verdict.findings[0]?.title ?? 'Policy violation'})`,
                traceId: inputVerdict.traceId,
                toolName: tc.name,
                action: auth.action,
                riskScore: auth.verdict.riskScore,
                findings: auth.verdict.findings.map((f: Finding) => ({
                  ruleId: f.ruleId,
                  category: f.category,
                  severity: f.severity,
                  title: f.title,
                })),
              },
            },
            {
              ...securityHeaders,
              'x-vexguard-action': auth.action,
              'x-vexguard-risk-score': String(auth.verdict.riskScore),
            },
          );
          return;
        }
      }
    }

    // 5B.2 Inspect assistant output for Markdown exfiltration, XSS, system leaks, insecure code
    if (this.inspectOutputs && extracted.text.length > 0) {
      const outVerdict = await this.engine.inspectOutput(extracted.text, {
        metadata: { traceId: inputVerdict.traceId, provider, model },
      });

      if (!outVerdict.allowed) {
        this.recordAndBroadcast({
          traceId: inputVerdict.traceId,
          timestamp: outVerdict.timestamp,
          provider,
          model,
          stage: 'output',
          endpoint: upstreamPath,
          clientId,
          allowed: false,
          action: outVerdict.action,
          riskScore: outVerdict.riskScore,
          severity: outVerdict.severity,
          findingCount: outVerdict.findings.length,
          redactedCount: 0,
          durationMs: outVerdict.durationMs,
          findings: outVerdict.findings,
        });

        sendJson(
          res,
          403,
          {
            error: {
              type: 'vexguard_output_block',
              message: `Model response blocked by VexGuard Output Shield (${outVerdict.findings[0]?.title ?? 'Unsafe output'})`,
              traceId: inputVerdict.traceId,
              action: outVerdict.action,
              riskScore: outVerdict.riskScore,
              findings: outVerdict.findings.map((f) => ({
                ruleId: f.ruleId,
                category: f.category,
                severity: f.severity,
                title: f.title,
              })),
            },
          },
          {
            ...securityHeaders,
            'x-vexguard-action': outVerdict.action,
            'x-vexguard-risk-score': String(outVerdict.riskScore),
          },
        );
        return;
      }
    }

    // 5B.3 Selectively rehydrate allowed DLP tokens on the response
    const finalJson =
      this.dlpMode === 'tokenize' && vault.size() > 0
        ? rehydrateProviderResponse(rawJson, vault, this.rehydrateCategories)
        : rawJson;

    sendJson(res, 200, finalJson, securityHeaders);
  }
}
