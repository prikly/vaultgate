import { FormEvent, useCallback, useEffect, useState } from "react";

interface Tenant {
  id: string;
  slug: string;
  name: string;
  rateLimitCapacity: number;
  rateLimitRefillPerSec: number;
}

interface KeySummary {
  id: string;
  prefix: string;
  scopes: string[];
  revokedAt: string | null;
}

interface AuditEntry {
  id: number;
  actorKeyPrefix: string | null;
  action: string;
  resource: string;
  statusCode: number;
  entryHash: string;
  createdAt: string;
}

interface MetricsSnapshot {
  totalRequests: number;
  avgLatencyMs: number;
  p95LatencyMs: number;
}

const API_BASE = import.meta.env.VITE_ADMIN_URL ?? "";

export default function App() {
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [activeTenantId, setActiveTenantId] = useState("");
  const [keys, setKeys] = useState<KeySummary[]>([]);
  const [audits, setAudits] = useState<AuditEntry[]>([]);
  const [metrics, setMetrics] = useState<MetricsSnapshot | null>(null);
  const [chainStatus, setChainStatus] = useState<string>("");
  const [issuedSecret, setIssuedSecret] = useState<string>("");

  const [slug, setSlug] = useState("acme-ai");
  const [name, setName] = useState("Acme AI");
  const [scopesInput, setScopesInput] = useState("read:*,write:jobs");

  const loadTenantsAndMetrics = useCallback(async () => {
    try {
      const [tRes, mRes] = await Promise.all([
        fetch(`${API_BASE}/admin/tenants`),
        fetch(`${API_BASE}/metrics`),
      ]);
      if (tRes.ok) {
        const body = (await tRes.json()) as { tenants: Tenant[] };
        setTenants(body.tenants);
        if (!activeTenantId && body.tenants[0]) {
          setActiveTenantId(body.tenants[0].id);
        }
      }
      if (mRes.ok) {
        setMetrics((await mRes.json()) as MetricsSnapshot);
      }
    } catch {
      // Admin server offline
    }
  }, [activeTenantId]);

  const loadTenantDetail = useCallback(async () => {
    if (!activeTenantId) return;
    const [kRes, aRes] = await Promise.all([
      fetch(`${API_BASE}/admin/tenants/${encodeURIComponent(activeTenantId)}/keys`),
      fetch(`${API_BASE}/admin/tenants/${encodeURIComponent(activeTenantId)}/audit`),
    ]);
    if (kRes.ok) setKeys(((await kRes.json()) as { keys: KeySummary[] }).keys);
    if (aRes.ok) setAudits(((await aRes.json()) as { entries: AuditEntry[] }).entries);
  }, [activeTenantId]);

  useEffect(() => {
    void loadTenantsAndMetrics();
  }, [loadTenantsAndMetrics]);

  useEffect(() => {
    void loadTenantDetail();
  }, [loadTenantDetail]);

  async function handleCreateTenant(e: FormEvent) {
    e.preventDefault();
    const res = await fetch(`${API_BASE}/admin/tenants`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ slug, name, rateLimitCapacity: 100, rateLimitRefillPerSec: 10 }),
    });
    if (res.ok) {
      const { tenant } = (await res.json()) as { tenant: Tenant };
      setActiveTenantId(tenant.id);
      void loadTenantsAndMetrics();
    }
  }

  async function handleIssueKey() {
    if (!activeTenantId) return;
    const scopes = scopesInput.split(",").map((s) => s.trim()).filter(Boolean);
    const res = await fetch(`${API_BASE}/admin/tenants/${encodeURIComponent(activeTenantId)}/keys`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scopes }),
    });
    if (res.ok) {
      const { key } = (await res.json()) as { key: { plaintextKey: string } };
      setIssuedSecret(key.plaintextKey);
      void loadTenantDetail();
    }
  }

  async function handleRotate(keyId: string) {
    const res = await fetch(`${API_BASE}/admin/keys/${encodeURIComponent(keyId)}/rotate`, { method: "POST" });
    if (res.ok) {
      const { key } = (await res.json()) as { key: { plaintextKey: string } };
      setIssuedSecret(key.plaintextKey);
      void loadTenantDetail();
    }
  }

  async function handleRevoke(keyId: string) {
    const res = await fetch(`${API_BASE}/admin/keys/${encodeURIComponent(keyId)}/revoke`, { method: "POST" });
    if (res.ok) void loadTenantDetail();
  }

  async function handleVerifyChain() {
    if (!activeTenantId) return;
    const res = await fetch(`${API_BASE}/admin/tenants/${encodeURIComponent(activeTenantId)}/audit/verify`);
    const body = (await res.json()) as { valid: boolean; checkedCount: number; brokenAtId?: number };
    setChainStatus(
      body.valid
        ? `VERIFIED (${body.checkedCount} entries)`
        : `TAMPER DETECTED at #${body.brokenAtId}`
    );
  }

  return (
    <div className="shell">
      <header className="top">
        <div>
          <h1>VaultGate Security Console</h1>
          <p>Multi-tenant API key lifecycle, rate-limit quotas &amp; tamper-evident audit verification</p>
        </div>
        <select value={activeTenantId} onChange={(e) => setActiveTenantId(e.target.value)} style={{ width: 240 }}>
          <option value="">Select tenant…</option>
          {tenants.map((t) => (
            <option key={t.id} value={t.id}>
              {t.name} ({t.slug})
            </option>
          ))}
        </select>
      </header>

      <section className="kpis">
        <div className="card">
          <div className="muted">Gateway Requests</div>
          <div className="kpi">{metrics?.totalRequests ?? 0}</div>
        </div>
        <div className="card">
          <div className="muted">Average Latency</div>
          <div className="kpi">{metrics?.avgLatencyMs ?? 0} ms</div>
        </div>
        <div className="card">
          <div className="muted">p95 Latency</div>
          <div className="kpi" style={{ color: "var(--indigo)" }}>{metrics?.p95LatencyMs ?? 0} ms</div>
        </div>
      </section>

      <section className="grid-2">
        <div className="card">
          <h2>Create Tenant &amp; Issue API Key</h2>
          <form onSubmit={handleCreateTenant} className="row-form">
            <input value={slug} onChange={(e) => setSlug(e.target.value)} placeholder="slug" style={{ flex: 1 }} />
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="name" style={{ flex: 1 }} />
            <button type="submit">Add Tenant</button>
          </form>
          <div className="row-form">
            <input value={scopesInput} onChange={(e) => setScopesInput(e.target.value)} placeholder="scopes" style={{ flex: 1 }} />
            <button type="button" onClick={handleIssueKey} disabled={!activeTenantId}>Issue Key</button>
          </div>
          {issuedSecret && (
            <div className="item">
              <span className="mono" style={{ color: "var(--green)", wordBreak: "break-all" }}>
                New Key (copy once): {issuedSecret}
              </span>
            </div>
          )}
        </div>

        <div className="card">
          <h2>API Keys ({keys.length})</h2>
          <div className="list">
            {keys.length === 0 && <div className="muted">No API keys for selected tenant.</div>}
            {keys.map((k) => (
              <div key={k.id} className="item">
                <div>
                  <div className="mono">vg_*_{k.prefix}_••••</div>
                  <div className="muted">{k.scopes.join(", ")}</div>
                </div>
                <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                  {k.revokedAt ? (
                    <span className="badge err">REVOKED</span>
                  ) : (
                    <>
                      <button type="button" className="ghost" onClick={() => handleRotate(k.id)}>Rotate</button>
                      <button type="button" className="danger" onClick={() => handleRevoke(k.id)}>Revoke</button>
                    </>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      <section className="card">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
          <h2>Hash-Chained Audit Trail ({audits.length})</h2>
          <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
            {chainStatus && (
              <span className={`badge ${chainStatus.startsWith("VERIFIED") ? "ok" : "err"}`}>{chainStatus}</span>
            )}
            <button type="button" className="ghost" onClick={handleVerifyChain} disabled={!activeTenantId}>
              Verify SHA-256 Chain
            </button>
          </div>
        </div>
        <div className="list">
          {audits.length === 0 && <div className="muted">No audit entries recorded yet.</div>}
          {audits.map((a) => (
            <div key={a.id} className="item">
              <div>
                <strong>{a.action}</strong> <span className="mono">{a.resource}</span>{" "}
                <span className="muted">({a.statusCode})</span>
              </div>
              <span className="mono muted">{a.entryHash.slice(0, 14)}…</span>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
