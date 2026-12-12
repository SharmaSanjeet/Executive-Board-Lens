import { useCallback, useEffect, useState } from "react";
import { api, getRole } from "../api";

type IncidentStatus = "open" | "monitoring" | "closed";

interface Incident {
  id: string;
  title: string;
  description: string;
  discovered_at: string;
  status: IncidentStatus;
  materiality_determined_at: string | null;
  disclosure_deadline: string | null;
  project_id: string | null;
  created_at: string;
}

function businessDaysBetween(from: Date, to: Date): number {
  const start = new Date(from.getFullYear(), from.getMonth(), from.getDate());
  const end = new Date(to.getFullYear(), to.getMonth(), to.getDate());
  let days = 0;
  const cursor = new Date(start);
  while (cursor < end) {
    cursor.setDate(cursor.getDate() + 1);
    if (cursor.getDay() !== 0 && cursor.getDay() !== 6) days++;
  }
  return days;
}

function DeadlineBadge({ incident }: { incident: Incident }) {
  if (!incident.disclosure_deadline) {
    return <span className="badge noclock">No clock yet</span>;
  }
  const deadline = new Date(incident.disclosure_deadline);
  const now = new Date();
  if (deadline < now) {
    const over = businessDaysBetween(deadline, now);
    return (
      <span className="badge deadline-over">
        Overdue {over > 0 ? `${over} business day${over > 1 ? "s" : ""}` : ""}
      </span>
    );
  }
  const left = businessDaysBetween(now, deadline);
  const cls = left <= 1 ? "deadline-warn" : "deadline-ok";
  return (
    <span className={`badge ${cls}`}>
      Due in {left} business day{left > 1 ? "s" : ""}
    </span>
  );
}

function fmtDate(iso: string | null): string {
  if (!iso) return "—";
  return new Date(iso).toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function NewIncidentForm({ onCreated }: { onCreated: () => Promise<void> }) {
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [discovered, setDiscovered] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function create(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api("/api/incidents", {
        method: "POST",
        body: JSON.stringify({
          title,
          description,
          discovered_at: new Date(discovered).toISOString(),
        }),
      });
      setTitle("");
      setDescription("");
      setDiscovered("");
      await onCreated();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="inline new-project" onSubmit={(e) => void create(e)}>
      {error && <div className="error-banner">{error}</div>}
      <div className="field wide">
        <label>Incident title</label>
        <input
          value={title}
          placeholder="Suspicious exfiltration from customer database"
          required
          maxLength={300}
          onChange={(e) => setTitle(e.target.value)}
        />
      </div>
      <div className="field wide">
        <label>Description</label>
        <input
          value={description}
          placeholder="What the SOC or IR team observed"
          onChange={(e) => setDescription(e.target.value)}
        />
      </div>
      <div className="field">
        <label>Discovered at</label>
        <input
          type="datetime-local"
          value={discovered}
          required
          onChange={(e) => setDiscovered(e.target.value)}
        />
      </div>
      <button className="primary" type="submit" disabled={busy || !discovered}>
        {busy ? "Creating…" : "Open incident"}
      </button>
    </form>
  );
}

type Recommendation = "material_indicated" | "not_indicated" | "inconclusive";

interface DeterminationFactor {
  dimension: string;
  direction: "material" | "immaterial" | "neutral";
  statement: string;
  evidence: string[];
}

interface DeterminationBrief {
  id: string;
  incident_id: string;
  recommendation: Recommendation;
  confidence: "low" | "medium" | "high";
  summary: string;
  factors: DeterminationFactor[];
  gaps: string[];
  committee_questions: string[];
  created_at: string;
}

const RECOMMENDATION_LABELS: Record<Recommendation, string> = {
  material_indicated: "Materiality indicated",
  not_indicated: "Not indicated",
  inconclusive: "Inconclusive",
};

const DIMENSION_LABELS: Record<string, string> = {
  regulatory: "Regulatory",
  financial: "Financial",
  operational: "Operational",
  technical: "Technical",
};

function DeterminationBriefCard({ incidentId }: { incidentId: string }) {
  const [brief, setBrief] = useState<DeterminationBrief | null>(null);
  const [missing, setMissing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const canGenerate = getRole() !== "viewer";

  useEffect(() => {
    setBrief(null);
    setMissing(false);
    setError("");
    api<DeterminationBrief>(`/api/incidents/${incidentId}/determination-brief`)
      .then(setBrief)
      .catch((err) => {
        const message = (err as Error).message;
        if (message.toLowerCase().includes("no determination brief")) setMissing(true);
        else setError(message);
      });
  }, [incidentId]);

  async function generate() {
    setBusy(true);
    setError("");
    try {
      const created = await api<DeterminationBrief>(
        `/api/incidents/${incidentId}/determination-brief`,
        { method: "POST" },
      );
      setBrief(created);
      setMissing(false);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card brief-card">
      <h3>Determination brief</h3>
      <div className="subtitle">
        Evidence-linked factors for the disclosure committee. Decision support
        with a documented trail — not a legal conclusion.
      </div>
      {error && <div className="error-banner">{error}</div>}
      {missing && (
        <div className="empty">
          No brief generated yet. Generate one to assemble the factors from the
          IR workspace findings and business context.
        </div>
      )}
      {brief && (
        <>
          <div className={`brief-banner brief-${brief.recommendation}`}>
            <span className="brief-rec">
              {RECOMMENDATION_LABELS[brief.recommendation]}
            </span>
            <span className="brief-meta">
              {brief.confidence} confidence · generated {fmtDate(brief.created_at)}
            </span>
          </div>
          <p className="brief-summary">{brief.summary}</p>
          {brief.factors.length > 0 ? (
            <ul className="brief-factors">
              {brief.factors.map((factor, i) => (
                <li key={i}>
                  <div className="brief-factor-head">
                    <span className={`badge dir-${factor.direction}`}>
                      {factor.direction}
                    </span>
                    <span className="brief-dimension">
                      {DIMENSION_LABELS[factor.dimension] ?? factor.dimension}
                    </span>
                  </div>
                  <div className="brief-statement">{factor.statement}</div>
                  {factor.evidence.length > 0 && (
                    <ul className="brief-evidence">
                      {factor.evidence.map((e, j) => (
                        <li key={j}>{e}</li>
                      ))}
                    </ul>
                  )}
                </li>
              ))}
            </ul>
          ) : (
            <div className="empty">No factors — the engine found no evidence to weigh.</div>
          )}
          {brief.gaps.length > 0 && (
            <div className="brief-gaps">
              <h4>Evidence gaps</h4>
              <ul>
                {brief.gaps.map((gap, i) => (
                  <li key={i}>{gap}</li>
                ))}
              </ul>
            </div>
          )}
          {brief.committee_questions.length > 0 && (
            <div className="brief-questions">
              <h4>Questions for the committee</h4>
              <ol>
                {brief.committee_questions.map((q, i) => (
                  <li key={i}>{q}</li>
                ))}
              </ol>
            </div>
          )}
          <div className="meta">
            Regenerating stores a new version — previous briefs stay on the
            audit trail. Same inputs always produce the same factors.
          </div>
        </>
      )}
      {canGenerate && (
        <div className="statement-actions">
          <button className="primary" disabled={busy} onClick={() => void generate()}>
            {busy ? "Generating…" : brief ? "Regenerate brief" : "Generate determination brief"}
          </button>
        </div>
      )}
    </div>
  );
}

function IncidentDetail({
  incident,
  onOpenProject,
  onChanged,
}: {
  incident: Incident;
  onOpenProject: (projectId: string) => void;
  onChanged: () => Promise<void>;
}) {
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function patch(body: Record<string, unknown>) {
    setBusy(true);
    setError("");
    try {
      await api(`/api/incidents/${incident.id}`, {
        method: "PATCH",
        body: JSON.stringify(body),
      });
      await onChanged();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function determineMateriality() {
    const confirmed = window.confirm(
      "Record the materiality determination now?\n\n" +
        "This starts the 4-business-day disclosure clock and the timestamp " +
        "becomes immutable — it cannot be changed later. This is part of the " +
        "legal trail.",
    );
    if (!confirmed) return;
    void patch({ materiality_determined_at: new Date().toISOString() });
  }

  return (
    <>
      <div className="card">
        <h2>{incident.title}</h2>
      <div className="subtitle">{incident.description || "No description."}</div>
      {error && <div className="error-banner">{error}</div>}
      <div className="kv">
        <div>
          <span className="k">Discovered</span>
          <span className="v">{fmtDate(incident.discovered_at)}</span>
        </div>
        <div>
          <span className="k">Status</span>
          <span className="v">
            <select
              value={incident.status}
              disabled={busy || getRole() === "viewer"}
              onChange={(e) => void patch({ status: e.target.value })}
            >
              <option value="open">Open</option>
              <option value="monitoring">Monitoring</option>
              <option value="closed">Closed</option>
            </select>
          </span>
        </div>
        <div>
          <span className="k">Materiality determined</span>
          <span className="v">{fmtDate(incident.materiality_determined_at)}</span>
        </div>
        <div>
          <span className="k">Disclosure deadline</span>
          <span className="v">
            {fmtDate(incident.disclosure_deadline)}{" "}
            {incident.disclosure_deadline && (
              <DeadlineBadge incident={incident} />
            )}
          </span>
        </div>
      </div>
      <div className="statement-actions">
        {getRole() !== "viewer" && !incident.materiality_determined_at && (
          <button className="primary" disabled={busy} onClick={determineMateriality}>
            Materiality determined — start clock
          </button>
        )}
        {incident.project_id && (
          <button
            className="ghost"
            disabled={busy}
            onClick={() => onOpenProject(incident.project_id!)}
          >
            Open IR workspace →
          </button>
        )}
      </div>
      <div className="meta" style={{ marginTop: 10 }}>
        Once the disclosure clock starts, the determination timestamp is
        immutable. Weekends are skipped; holidays are not modeled.
      </div>
      </div>
      <DeterminationBriefCard incidentId={incident.id} />
    </>
  );
}

export default function IncidentsPage({
  onOpenProject,
}: {
  onOpenProject: (projectId: string) => void;
}) {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [selected, setSelected] = useState<Incident | null>(null);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      const list = await api<Incident[]>("/api/incidents");
      setIncidents(list);
      if (selected) {
        setSelected(list.find((i) => i.id === selected.id) ?? null);
      }
    } catch (err) {
      setError((err as Error).message);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected?.id]);

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function deleteIncident(incident: Incident) {
    const confirmed = window.confirm(
      `Delete incident "${incident.title}"? The IR workspace project and its ` +
        "documents are kept. This cannot be undone.",
    );
    if (!confirmed) return;
    setError("");
    try {
      await api(`/api/incidents/${incident.id}`, { method: "DELETE" });
      if (selected?.id === incident.id) setSelected(null);
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  const canWrite = getRole() === "admin" || getRole() === "analyst";

  return (
    <div className="page">
      {error && <div className="error-banner">{error}</div>}
      {selected && (
        <IncidentDetail
          incident={selected}
          onOpenProject={onOpenProject}
          onChanged={load}
        />
      )}
      <div className="card">
        <h2>Incidents</h2>
        <div className="subtitle">
          Security incidents under disclosure assessment. The 4-business-day
          clock (Form 8-K Item 1.05) starts when materiality is determined.
        </div>
        {incidents.length === 0 ? (
          <div className="empty">
            {canWrite
              ? "No incidents yet. Open one when your SOC or IR team reports a potential breach."
              : "No incidents yet."}
          </div>
        ) : (
          <ul className="entity-list">
            {incidents.map((incident) => (
              <li
                key={incident.id}
                className="clickable"
                onClick={() =>
                  setSelected(selected?.id === incident.id ? null : incident)
                }
              >
                <span>
                  {incident.title}
                  <span className="meta">
                    discovered {fmtDate(incident.discovered_at)}
                  </span>
                </span>
                <span className="actions">
                  <DeadlineBadge incident={incident} />
                  <span className={`badge st-${incident.status}`}>{incident.status}</span>
                  {getRole() === "admin" && (
                    <button
                      className="ghost danger"
                      onClick={(e) => {
                        e.stopPropagation();
                        void deleteIncident(incident);
                      }}
                    >
                      Delete
                    </button>
                  )}
                </span>
              </li>
            ))}
          </ul>
        )}
        {canWrite && <NewIncidentForm onCreated={load} />}
      </div>
    </div>
  );
}
