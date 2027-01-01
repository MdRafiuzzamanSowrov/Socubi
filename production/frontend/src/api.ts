export interface Overview {
  events: number;
  alerts: number;
  incidents: number;
  severity: Record<string, number>;
  overall_risk: number;
  asset_count: number;
  coverage_percent: number;
  audit_chain_valid: boolean;
}

export interface Alert {
  id: string;
  ts: string;
  rule_id: string;
  title: string;
  severity: string;
  mitre: string;
  host: string;
  user: string;
  src_ip: string;
  risk: number;
  status: string;
}

const base = import.meta.env.VITE_API_BASE ?? "";

export async function fetchOverview(): Promise<Overview> {
  const r = await fetch(`${base}/api/overview`);
  if (!r.ok) throw new Error(`overview ${r.status}`);
  return r.json();
}

export async function fetchAlerts(): Promise<Alert[]> {
  const r = await fetch(`${base}/api/alerts`);
  if (!r.ok) throw new Error(`alerts ${r.status}`);
  const data = await r.json();
  return data.items ?? [];
}
