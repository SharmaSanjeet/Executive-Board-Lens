import { useEffect, useState } from "react";
import { api } from "../api";

interface ChecklistItem {
  item: string;
  done: boolean | null;
}

interface DashboardIncident {
  id: string;
  title: string;
  description: string;
  discovered_at: string;
  status: "open" | "monitoring" | "closed";
  materiality_determined_at: string | null;
  disclosure_deadline: string | null;
  days_remaining: number | null;
  findings_count: number;
  latest_brief: { recommendation: string; confidence: string; created_at: string } | null;
  latest_memo: { version: number; decision: string; decided_at: string } | null;
  checklist: ChecklistItem[];
}

interface Dashboard {
  generated_at: string;
  organization: string | null;
  stats: {
    incidents_total: number;
    incidents_open: number;
    clocks_running: number;
    overdue: number;
    awaiting_determination: number;
    memos_recorded: number;
  };
  incidents: DashboardIncident[];
  committee: { name: string; role: string }[];
}

function fmtDate(iso: string | null): string {
  if (!iso) return "—";
  return new Date(iso).toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}

function ClockBadge({ incident }: { incident: DashboardIncident }) {
  if (incident.days_remaining === null) {
    return <span className="badge noclock">No clock yet</span>;
  }
  if (incident.days_remaining < 0) {
    const over = -incident.days_remaining;
    return (
      <span className="badge deadline-over">
        Overdue {over} business day{over !== 1 ? "s" : ""}
      </span>
    );
  }
  const cls = incident.days_remaining <= 1 ? "deadline-warn" : "deadline-ok";
  return (
    <span className={`badge ${cls}`}>
      {incident.days_remaining} business day{incident.days_remaining !== 1 ? "s" : ""} left
    </span>
  );
}

function BriefChip({ incident }: { incident: DashboardIncident }) {
  if (!incident.latest_brief) return null;
  const rec = incident.latest_brief.recommendation;
  const cls =
    rec === "material_indicated"
      ? "dir-material"
      : rec === "not_indicated"
        ? "dir-immaterial"
        : "dir-neutral";
  return (
    <span className={`badge ${cls}`}>
      brief: {rec.replace("_", " ")}
    </span>
  );
}

function MemoChip({ incident }: { incident: DashboardIncident }) {
  if (!incident.latest_memo) return null;
  const cls = incident.latest_memo.decision === "material" ? "dir-material" : "dir-immaterial";
  return (
    <span className={`badge ${cls}`}>
      memo v{incident.latest_memo.version}: {incident.latest_memo.decision.replace("_", " ")}
    </span>
  );
}

function Checklist({ items }: { items: ChecklistItem[] }) {
  return (
    <ul className="checklist">
      {items.map((c) => (
        <li key={c.item} className={c.done === null ? "pending" : c.done ? "done" : "todo"}>
          <span className="tick">
            {c.done === null ? "–" : c.done ? "✓" : "✗"}
          </span>
          {c.item}
        </li>
      ))}
    </ul>
  );
}

function StatCard({ label, value, tone }: { label: string; value: number; tone?: string }) {
  return (
    <div className={`stat-card ${tone ?? ""}`}>
      <span className="stat-value">{value}</span>
      <span className="stat-label">{label}</span>
    </div>
  );
}

export default function AuditCommitteePage() {
  const [data, setData] = useState<Dashboard | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    api<Dashboard>("/api/audit-committee/dashboard")
      .then(setData)
      .catch((err) => setError((err as Error).message));
  }, []);

  if (error) {
    return (
      <div className="page">
        <div className="error-banner">{error}</div>
      </div>
    );
  }
  if (!data) {
    return (
      <div className="page">
        <div className="card">
          <div className="empty">Loading dashboard…</div>
        </div>
      </div>
    );
  }

  return (
    <div className="page">
      <div className="card audit-head">
        <h2>Audit Committee Dashboard</h2>
        <div className="subtitle">
          {data.organization ? data.organization : "Your organization"} — every
          incident, its disclosure clock, and 8-K readiness on one screen.
          Read-only oversight: the work happens in Incidents.
        </div>
        <div className="meta">Generated {fmtDate(data.generated_at)}</div>
        <div className="stat-row">
          <StatCard label="Open incidents" value={data.stats.incidents_open} />
          <StatCard label="Clocks running" value={data.stats.clocks_running} />
          <StatCard label="Overdue" value={data.stats.overdue} tone={data.stats.overdue > 0 ? "danger" : ""} />
          <StatCard label="Awaiting determination" value={data.stats.awaiting_determination} />
          <StatCard label="Memos recorded" value={data.stats.memos_recorded} />
        </div>
      </div>

      {data.incidents.length === 0 ? (
        <div className="card">
          <div className="empty">
            No incidents yet — the dashboard fills in when incidents are
            opened in Incidents.
          </div>
        </div>
      ) : (
        data.incidents.map((incident) => (
          <div key={incident.id} className="card audit-row">
            <div className="audit-row-head">
              <h3>{incident.title}</h3>
              <span className="actions">
                <ClockBadge incident={incident} />
                <span className={`badge st-${incident.status}`}>{incident.status}</span>
              </span>
            </div>
            <div className="audit-chips">
              <BriefChip incident={incident} />
              <MemoChip incident={incident} />
              <span className="meta">{incident.findings_count} finding(s) in workspace</span>
            </div>
            <div className="kv">
              <div>
                <span className="k">Discovered</span>
                <span className="v">{fmtDate(incident.discovered_at)}</span>
              </div>
              <div>
                <span className="k">Materiality determined</span>
                <span className="v">{fmtDate(incident.materiality_determined_at)}</span>
              </div>
              <div>
                <span className="k">Disclosure deadline</span>
                <span className="v">{fmtDate(incident.disclosure_deadline)}</span>
              </div>
              <div>
                <span className="k">Committee decision</span>
                <span className="v">
                  {incident.latest_memo
                    ? `${incident.latest_memo.decision === "material" ? "Material" : "Not material"} (v${incident.latest_memo.version}, ${fmtDate(incident.latest_memo.decided_at)})`
                    : "Not recorded yet"}
                </span>
              </div>
            </div>
            <div className="checklist-wrap">
              <h4>8-K readiness</h4>
              <Checklist items={incident.checklist} />
            </div>
          </div>
        ))
      )}

      <div className="card">
        <h3>Disclosure committee</h3>
        {data.committee.length === 0 ? (
          <div className="empty">
            No roster yet — add members in Business Context so materiality
            decisions have a named, documented cast.
          </div>
        ) : (
          <ul className="committee-list">
            {data.committee.map((m) => (
              <li key={m.name}>
                {m.name}
                {m.role && <span className="meta"> — {m.role}</span>}
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
