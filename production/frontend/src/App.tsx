import { useEffect, useState } from "react";
import { fetchAlerts, fetchOverview, type Alert, type Overview } from "./api";

function Kpi({ label, value, hint }: { label: string; value: string; hint: string }) {
  return (
    <div className="kpi">
      <div className="kpi-label">{label}</div>
      <div className="kpi-value">{value}</div>
      <div className="kpi-hint">{hint}</div>
    </div>
  );
}

export default function App() {
  const [overview, setOverview] = useState<Overview | null>(null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [error, setError] = useState<string>("");

  useEffect(() => {
    Promise.all([fetchOverview(), fetchAlerts()])
      .then(([ov, al]) => {
        setOverview(ov);
        setAlerts(al);
      })
      .catch((e) => setError(String(e)));
  }, []);

  return (
    <main>
      <header>
        <h1>PROHORI AI</h1>
        <p>Threat command center — production stack (React + FastAPI)</p>
      </header>
      {error && <p className="error">API unreachable: {error}</p>}
      <section className="kpis">
        <Kpi label="Total events" value={String(overview?.events ?? "–")} hint="telemetry ingested" />
        <Kpi label="Alerts" value={String(overview?.alerts ?? "–")}
             hint={`${overview?.severity?.critical ?? 0} critical · ${overview?.severity?.high ?? 0} high`} />
        <Kpi label="Open incidents" value={String(overview?.incidents ?? "–")} hint="correlated" />
        <Kpi label="Overall risk" value={overview ? `${overview.overall_risk} / 100` : "–"} hint="max alert risk" />
        <Kpi label="MITRE coverage" value={overview ? `${overview.coverage_percent}%` : "–"}
             hint="techniques with detection" />
        <Kpi label="Assets monitored" value={String(overview?.asset_count ?? "–")} hint="hosts & endpoints" />
      </section>
      <section>
        <h2>Alert queue</h2>
        <table>
          <thead>
            <tr>
              <th>Severity</th><th>Alert</th><th>Host / User</th><th>IP</th>
              <th>MITRE</th><th>Risk</th><th>Status</th><th>Time</th>
            </tr>
          </thead>
          <tbody>
            {alerts.map((a) => (
              <tr key={a.id}>
                <td><span className={`pill ${a.severity}`}>{a.severity}</span></td>
                <td>{a.title}<div className="muted">{a.id}</div></td>
                <td>{a.host}{a.user ? ` / ${a.user}` : ""}</td>
                <td>{a.src_ip || "–"}</td>
                <td>{a.mitre}</td>
                <td>{a.risk}</td>
                <td>{a.status}</td>
                <td>{new Date(a.ts).toLocaleString()}</td>
              </tr>
            ))}
            {alerts.length === 0 && (
              <tr><td colSpan={8} className="muted">No alerts yet.</td></tr>
            )}
          </tbody>
        </table>
      </section>
    </main>
  );
}
