import { useCallback, useEffect, useState } from "react";
import { api, download, getRole } from "../api";

interface DocumentRow {
  id: string;
  filename: string;
  status: string;
  injection_flags: string[];
  page_count: number | null;
}

interface SourceRef {
  filename?: string;
  pages?: number[];
  sections?: string[];
  url?: string | null;
}

interface FindingRow {
  id: string;
  document_id: string;
  title: string;
  severity_stated: string;
  affected_asset: string;
  description: string;
  cvss_score: number | null;
  evidence: string;
  evidence_redacted: boolean;
  source_ref: SourceRef;
}

interface GroupRow {
  id: string;
  group_type: string;
  rationale: string;
  combined_severity: string;
  status: string;
  finding_ids: string[];
}

interface DecisionOption {
  option: string;
  cost: string;
  effort: string;
  timeline: string;
  residual_risk: string;
}

interface FinancialRange {
  low: number;
  likely: number;
  high: number;
  confidence: string;
}

interface StatementContent {
  what_could_happen: string;
  business_function_affected: string;
  likelihood: { level: string; rationale: string };
  impact: {
    qualitative: string;
    financial_range: FinancialRange | null;
    regulatory_exposure: string | null;
  };
  decision_options: DecisionOption[];
  assumptions: string[];
}

interface StatementRow {
  id: string;
  statement_key: string;
  version: number;
  title: string;
  status: string;
  likelihood_level: string;
  confidence: string;
  content: StatementContent;
  source_finding_ids: string[];
  missing_context: string[];
  group_id: string | null;
}

interface VerificationRow {
  claim_ref: string;
  verdict: string;
  explanation: string;
}

interface TraceEntry {
  finding_id: string;
  title: string;
  severity_stated: string;
  filename: string | null;
  pages: number[];
  sections: string[];
}

type Tab = "documents" | "findings" | "groups" | "statements" | "review" | "board";

interface BoardRisk {
  statement_id: string;
  title: string;
  what_could_happen: string;
  likelihood_level: string;
  confidence: string;
  impact_qualitative: string;
  financial_range: FinancialRange | null;
  regulatory_exposure: string | null;
  decision_options: DecisionOption[];
  missing_context: string[];
  source_finding_count: number;
  verification: { supported: number; unsupported: number; insufficient: number; claims: number };
  approved_by: string | null;
}

interface TimelineEvent {
  date: string;
  title: string;
  likelihood_level: string;
  financial_range: FinancialRange | null;
  cumulative: {
    count: number;
    quantified: number;
    low: number;
    likely: number;
    high: number;
  };
}

interface BoardSummary {
  project_name: string;
  generated_at: string;
  board_ready: boolean;
  counts: {
    findings: number;
    confirmed_groups: number;
    statements_total: number;
    statements_pending: number;
    statements_approved: number;
  };
  risks: BoardRisk[];
  timeline: TimelineEvent[];
}

const SEVERITY_CLASS: Record<string, string> = {
  Critical: "sev-critical",
  High: "sev-high",
  Medium: "sev-medium",
  Low: "sev-low",
};

const STATUS_CLASS: Record<string, string> = {
  draft: "st-draft",
  in_review: "st-review",
  changes_requested: "st-changes",
  approved: "st-approved",
  retired: "st-retired",
  proposed: "st-draft",
  confirmed: "st-approved",
  rejected: "st-retired",
};

function severityBadge(sev: string): string {
  return `badge ${SEVERITY_CLASS[sev] ?? "sev-low"}`;
}

function statusBadge(status: string): string {
  return `badge ${STATUS_CLASS[status] ?? "st-draft"}`;
}

function money(v: number): string {
  return `$${v.toLocaleString()}`;
}

function RangeBar({
  range,
  max,
}: {
  range: FinancialRange;
  max: number;
}) {
  const scale = max > 0 ? max : range.high;
  const left = (range.low / scale) * 100;
  const width = Math.max(((range.high - range.low) / scale) * 100, 2);
  const marker = (range.likely / scale) * 100;
  return (
    <div className="rangebar">
      <div className="rangebar-track">
        <div className="rangebar-fill" style={{ left: `${left}%`, width: `${width}%` }} />
        <div className="rangebar-marker" style={{ left: `${marker}%` }} title={`likely ${money(range.likely)}`} />
      </div>
      <div className="rangebar-labels">
        <span>{money(range.low)}</span>
        <span className="likely">likely {money(range.likely)}</span>
        <span>{money(range.high)}</span>
      </div>
    </div>
  );
}

const LIKELIHOOD_RANK: Record<string, number> = {
  very_likely: 4,
  likely: 3,
  possible: 2,
  unlikely: 1,
};

function LikelihoodDots({ level }: { level: string }) {
  const rank = LIKELIHOOD_RANK[level.toLowerCase().replace(/[\s-]/g, "_")] ?? 2;
  return (
    <span className="lk-dots" title={`${level} likelihood`}>
      {[1, 2, 3, 4].map((i) => (
        <span key={i} className={`lk-dot${i <= rank ? " on" : ""}`} />
      ))}
    </span>
  );
}

function ActionButton({
  label,
  busy,
  onClick,
  variant = "ghost",
}: {
  label: string;
  busy?: boolean;
  onClick: () => void;
  variant?: "ghost" | "primary";
}) {
  return (
    <button className={variant} disabled={busy} onClick={onClick}>
      {busy ? "Working…" : label}
    </button>
  );
}

function StatementEditForm({
  statement,
  busy,
  onSave,
  onCancel,
}: {
  statement: StatementRow;
  busy: boolean;
  onSave: (payload: Record<string, unknown>) => void;
  onCancel: () => void;
}) {
  const range = statement.content?.impact?.financial_range ?? null;
  const [title, setTitle] = useState(statement.title);
  const [what, setWhat] = useState(statement.content?.what_could_happen ?? "");
  const [fn, setFn] = useState(statement.content?.business_function_affected ?? "");
  const [likelihood, setLikelihood] = useState(statement.likelihood_level);
  const [confidence, setConfidence] = useState(statement.confidence);
  const [qualitative, setQualitative] = useState(statement.content?.impact?.qualitative ?? "");
  const [regulatory, setRegulatory] = useState(statement.content?.impact?.regulatory_exposure ?? "");
  const [low, setLow] = useState(range ? String(range.low) : "");
  const [likely, setLikely] = useState(range ? String(range.likely) : "");
  const [high, setHigh] = useState(range ? String(range.high) : "");
  const [rangeConfidence, setRangeConfidence] = useState(range?.confidence ?? "low");
  const [comment, setComment] = useState("");

  function submit(e: React.FormEvent) {
    e.preventDefault();
    const payload: Record<string, unknown> = {
      title,
      what_could_happen: what,
      business_function_affected: fn,
      likelihood_level: likelihood,
      confidence,
      impact_qualitative: qualitative,
      regulatory_exposure: regulatory,
      comment,
    };
    if (low !== "" && likely !== "" && high !== "") {
      payload.financial_range = {
        low: Number(low),
        likely: Number(likely),
        high: Number(high),
        confidence: rangeConfidence,
      };
    }
    onSave(payload);
  }

  return (
    <div className="statement-card statement-edit">
      <div className="statement-head">
        <h3>Edit statement</h3>
        <span className="meta">
          editing v{statement.version} — saving creates v{statement.version + 1} as a new draft
        </span>
      </div>
      <form onSubmit={submit}>
        <div className="edit-grid">
          <div className="field wide">
            <label>Title</label>
            <input value={title} onChange={(e) => setTitle(e.target.value)} required />
          </div>
          <div className="field">
            <label>Likelihood</label>
            <select value={likelihood} onChange={(e) => setLikelihood(e.target.value)}>
              {["high", "medium", "low"].map((l) => <option key={l}>{l}</option>)}
            </select>
          </div>
          <div className="field">
            <label>Confidence</label>
            <select value={confidence} onChange={(e) => setConfidence(e.target.value)}>
              {["low", "medium", "high"].map((c) => <option key={c}>{c}</option>)}
            </select>
          </div>
          <div className="field wide">
            <label>What could happen</label>
            <textarea rows={3} value={what} onChange={(e) => setWhat(e.target.value)} />
          </div>
          <div className="field">
            <label>Business function affected</label>
            <input value={fn} onChange={(e) => setFn(e.target.value)} />
          </div>
          <div className="field">
            <label>Regulatory exposure</label>
            <input
              value={regulatory}
              placeholder="empty clears it"
              onChange={(e) => setRegulatory(e.target.value)}
            />
          </div>
          <div className="field wide">
            <label>Impact (qualitative)</label>
            <textarea rows={2} value={qualitative} onChange={(e) => setQualitative(e.target.value)} />
          </div>
          <div className="field wide">
            <label>Financial exposure — low / likely / high (annualized, whole dollars)</label>
            <div className="range-inputs">
              <input type="number" min={0} value={low} placeholder="low" onChange={(e) => setLow(e.target.value)} />
              <input type="number" min={0} value={likely} placeholder="likely" onChange={(e) => setLikely(e.target.value)} />
              <input type="number" min={0} value={high} placeholder="high" onChange={(e) => setHigh(e.target.value)} />
              <select value={rangeConfidence} onChange={(e) => setRangeConfidence(e.target.value)}>
                {["low", "medium", "high"].map((c) => <option key={c}>{c}</option>)}
              </select>
            </div>
          </div>
          <div className="field wide">
            <label>Change note (recorded in the audit trail)</label>
            <input
              value={comment}
              placeholder="e.g. tightened wording after reviewer feedback"
              onChange={(e) => setComment(e.target.value)}
            />
          </div>
        </div>
        <div className="edit-actions">
          <button className="primary" type="submit" disabled={busy}>
            {busy ? "Saving…" : "Save as new version"}
          </button>
          <button className="ghost" type="button" onClick={onCancel}>
            Cancel
          </button>
        </div>
      </form>
    </div>
  );
}

function FindingItem({ finding }: { finding: FindingRow }) {
  const [open, setOpen] = useState(false);
  const refs = [
    finding.source_ref.pages?.length ? `p. ${finding.source_ref.pages.join(", ")}` : "",
    finding.source_ref.sections?.length ? `§ ${finding.source_ref.sections.join(", ")}` : "",
  ].filter(Boolean).join(" · ");
  return (
    <div className={`finding-item${open ? " open" : ""}`}>
      <button className="finding-row" onClick={() => setOpen(!open)}>
        <span className={severityBadge(finding.severity_stated)}>{finding.severity_stated}</span>
        <span className="finding-title">{finding.title}</span>
        <span className="finding-meta">
          {finding.affected_asset}
          {finding.cvss_score != null && ` · CVSS ${finding.cvss_score}`}
          {refs && ` · ${refs}`}
        </span>
        <span className="finding-chevron">{open ? "▾" : "▸"}</span>
      </button>
      {open && (
        <div className="finding-evidence">
          {finding.evidence_redacted && (
            <span className="badge sev-medium" style={{ marginBottom: 8 }}>
              evidence redacted
            </span>
          )}
          {finding.evidence || "No evidence recorded."}
          {finding.source_ref.url && (
            <a className="source-link" href={finding.source_ref.url} target="_blank" rel="noreferrer">
              open in Jira ↗
            </a>
          )}
        </div>
      )}
    </div>
  );
}

function JiraImportPanel({
  projectId,
  onImported,
}: {
  projectId: string;
  onImported: () => void;
}) {
  const [site, setSite] = useState("");
  const [email, setEmail] = useState("");
  const [token, setToken] = useState("");
  const [tokenSet, setTokenSet] = useState(false);
  const [jql, setJql] = useState("");
  const [status, setStatus] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");

  useEffect(() => {
    api<{ site: string; email: string; token_set: boolean }>("/api/integrations/jira")
      .then((s) => {
        setSite(s.site);
        setEmail(s.email);
        setTokenSet(s.token_set);
      })
      .catch(() => {
        /* settings load is best-effort; the form still works */
      });
  }, []);

  async function saveConnection(e: React.FormEvent) {
    e.preventDefault();
    setBusy("save");
    setError("");
    setStatus("");
    try {
      await api("/api/integrations/jira", {
        method: "PUT",
        body: JSON.stringify({ site, email, token }),
      });
      setTokenSet(true);
      setToken("");
      setStatus("Jira connection saved.");
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy("");
    }
  }

  async function runImport(e: React.FormEvent) {
    e.preventDefault();
    setBusy("import");
    setError("");
    setStatus("");
    try {
      const doc = await api<{ id: string; filename: string }>("/api/integrations/jira/import", {
        method: "POST",
        body: JSON.stringify({ project_id: projectId, jql }),
      });
      setStatus(`Imported findings from Jira into "${doc.filename}".`);
      onImported();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy("");
    }
  }

  return (
    <div className="card jira-panel">
      <h2>Import from Jira</h2>
      <div className="subtitle">
        Pull issues straight into findings — structured data, no extraction
        pass. Re-running the same JQL refreshes the same import.
      </div>
      {error && <div className="error-banner">{error}</div>}
      {status && <div className="report-box">{status}</div>}
      {!tokenSet && (
        <form className="inline" onSubmit={saveConnection}>
          <div className="field">
            <label>Jira site</label>
            <input
              value={site}
              placeholder="https://yourcompany.atlassian.net"
              required
              onChange={(e) => setSite(e.target.value)}
            />
          </div>
          <div className="field">
            <label>Email</label>
            <input
              type="email"
              value={email}
              placeholder="you@yourcompany.com"
              required
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>
          <div className="field">
            <label>API token</label>
            <input
              type="password"
              value={token}
              placeholder="created at id.atlassian.com"
              required
              minLength={8}
              onChange={(e) => setToken(e.target.value)}
            />
          </div>
          <button className="primary" type="submit" disabled={busy === "save"}>
            {busy === "save" ? "Saving…" : "Save connection"}
          </button>
        </form>
      )}
      {tokenSet && (
        <>
          <div className="jira-connected">
            Connected to {site} as {email} —{" "}
            <button className="link" onClick={() => setTokenSet(false)}>
              update credentials
            </button>
          </div>
          <form className="inline" onSubmit={runImport}>
            <div className="field wide">
              <label>JQL query</label>
              <input
                value={jql}
                placeholder="project = SEC AND labels = vulnerability"
                required
                onChange={(e) => setJql(e.target.value)}
              />
            </div>
            <button className="primary" type="submit" disabled={busy === "import"}>
              {busy === "import" ? "Importing…" : "Import from Jira"}
            </button>
          </form>
        </>
      )}
    </div>
  );
}

function DropZone({
  disabled,
  onFile,
}: {
  disabled?: boolean;
  onFile: (file: File) => void;
}) {
  const [dragging, setDragging] = useState(false);
  return (
    <label
      className={`dropzone${dragging ? " dragover" : ""}${disabled ? " disabled" : ""}`}
      onDragOver={(e) => {
        e.preventDefault();
        if (!disabled) setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={(e) => {
        e.preventDefault();
        setDragging(false);
        if (!disabled) {
          const file = e.dataTransfer.files?.[0];
          if (file) onFile(file);
        }
      }}
    >
      <input
        type="file"
        accept=".pdf,.docx,.csv,.xml"
        disabled={disabled}
        onChange={(e) => {
          const file = e.target.files?.[0];
          if (file) onFile(file);
          e.target.value = "";
        }}
      />
      <svg className="drop-icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
        <path d="M12 16V5m0 0l-4 4m4-4l4 4" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
        <path d="M4 15v3a2 2 0 002 2h12a2 2 0 002-2v-3" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
      </svg>
      <span className="drop-title">{disabled ? "Uploading…" : "Drag & drop a report here"}</span>
      <span className="drop-sub">or click to browse · PDF, DOCX, CSV, Burp XML or Qualys CSV · up to 50 MB</span>
    </label>
  );
}

function FileIcon({ filename }: { filename: string }) {
  const lower = filename.toLowerCase();
  const ext = lower.startsWith("jira")
    ? "jira"
    : lower.endsWith(".pdf")
      ? "pdf"
      : lower.endsWith(".docx")
        ? "doc"
        : lower.endsWith(".csv")
          ? "csv"
          : lower.endsWith(".xml")
            ? "xml"
            : "file";
  return <span className={`file-icon fi-${ext}`}>{ext === "jira" ? "JIRA" : ext.toUpperCase()}</span>;
}

function DocStepper({ doc }: { doc: DocumentRow }) {
  const ingested = doc.page_count != null || doc.status === "extracted";
  const ingestedLabel =
    doc.page_count != null ? `Ingested (${doc.page_count} pages)` : "Imported";
  const steps = [
    { label: "Uploaded", state: "done" as const },
    {
      label: ingested ? ingestedLabel : "Not ingested",
      state: ingested ? ("done" as const) : ("todo" as const),
    },
    { label: stepLabel(doc.status), state: stepState(doc.status) },
  ];
  return (
    <span className="stepper">
      {steps.map((s, i) => (
        <span key={i} className={`step ${s.state}`}>
          <span className="step-dot" />
          {s.label}
        </span>
      ))}
      {doc.injection_flags.length > 0 && (
        <span className="badge sev-high">{doc.injection_flags.length} injection flag(s)</span>
      )}
    </span>
  );
}

function stepLabel(status: string): string {
  if (status === "extracted") return "Extracted";
  if (status === "extracting") return "Extracting…";
  if (status === "failed") return "Extraction failed";
  return "Not extracted";
}

function stepState(status: string): "done" | "active" | "todo" | "error" {
  if (status === "extracted") return "done";
  if (status === "extracting") return "active";
  if (status === "failed") return "error";
  return "todo";
}

export default function ProjectPage({
  project,
  onBack,
  onOpenContext,
}: {
  project: { id: string; name: string; description: string };
  onBack: () => void;
  onOpenContext?: () => void;
}) {
  const [tab, setTab] = useState<Tab>("documents");
  const [onboardingDismissed, setOnboardingDismissed] = useState(false);
  const role = getRole();
  const canRun = role === "admin" || role === "analyst";
  const canDecide = canRun || role === "reviewer";
  const canApprove = role === "admin" || role === "reviewer";

  const [docs, setDocs] = useState<DocumentRow[]>([]);
  const [findings, setFindings] = useState<FindingRow[]>([]);
  const [groups, setGroups] = useState<GroupRow[]>([]);
  const [statements, setStatements] = useState<StatementRow[]>([]);
  const [verification, setVerification] = useState<Record<string, VerificationRow[]>>({});
  const [trace, setTrace] = useState<Record<string, TraceEntry[]>>({});
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState("");
  const [editingId, setEditingId] = useState("");
  const [findingQuery, setFindingQuery] = useState("");
  const [findingSeverity, setFindingSeverity] = useState("all");
  const [findingDoc, setFindingDoc] = useState("all");

  const loadAll = useCallback(async () => {
    setError("");
    try {
      const [d, f, g, s] = await Promise.all([
        api<DocumentRow[]>(`/api/documents?project_id=${project.id}`),
        api<FindingRow[]>(`/api/findings?project_id=${project.id}`),
        api<GroupRow[]>(`/api/projects/${project.id}/finding-groups`),
        api<StatementRow[]>(`/api/projects/${project.id}/risk-statements`),
      ]);
      setDocs(d);
      setFindings(f);
      setGroups(g);
      setStatements(s);
    } catch (e) {
      setError((e as Error).message);
    }
  }, [project.id]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function run(key: string, fn: () => Promise<unknown>, message: string) {
    setBusy(key);
    setError("");
    setNotice("");
    try {
      await fn();
      await loadAll();
      setNotice(message);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy("");
    }
  }

  async function saveEdit(id: string, payload: Record<string, unknown>) {
    setBusy(`edit-${id}`);
    setError("");
    setNotice("");
    try {
      await api(`/api/risk-statements/${id}`, { method: "PATCH", body: JSON.stringify(payload) });
      setEditingId("");
      await loadAll();
      setNotice("Statement edited — saved as a new draft version.");
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy("");
    }
  }

  async function upload(file: File) {
    const body = new FormData();
    body.append("file", file);
    await run("upload", () => api(`/api/documents?project_id=${project.id}`, { method: "POST", body }), "Document uploaded.");
  }

  async function verifyStatement(id: string) {
    await run(`verify-${id}`, () => api(`/api/risk-statements/${id}/verify`, { method: "POST" }), "Verification pass complete.");
    try {
      const detail = await api<StatementRow & { verification: VerificationRow[] }>(`/api/risk-statements/${id}`);
      setVerification((v) => ({ ...v, [id]: detail.verification }));
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function loadTrace(id: string) {
    try {
      const t = await api<{ source_findings: TraceEntry[] }>(`/api/risk-statements/${id}/trace`);
      setTrace((prev) => ({ ...prev, [id]: prev[id] ? [] : t.source_findings }));
    } catch (e) {
      setError((e as Error).message);
    }
  }

  const pending = statements.filter((s) =>
    ["draft", "in_review", "changes_requested"].includes(s.status),
  );

  async function reviewStatement(
    id: string,
    action: "submit" | "approve" | "request_changes",
    comment: string,
    acknowledge: boolean,
  ) {
    await run(
      `review-${id}`,
      () =>
        api(`/api/risk-statements/${id}/review`, {
          method: "POST",
          body: JSON.stringify({
            action,
            comment,
            acknowledge_unsupported: acknowledge,
          }),
        }),
      "Review decision recorded.",
    );
  }

  const findingTitles = new Map(findings.map((f) => [f.id, f]));

  const docNames = new Map(docs.map((d) => [d.id, d.filename]));
  const severities = [...new Set(findings.map((f) => f.severity_stated))].filter(Boolean);
  const usedDocIds = [...new Set(findings.map((f) => f.document_id))];
  const filteredFindings = findings.filter((f) => {
    if (findingSeverity !== "all" && f.severity_stated !== findingSeverity) return false;
    if (findingDoc !== "all" && f.document_id !== findingDoc) return false;
    const q = findingQuery.trim().toLowerCase();
    if (q) {
      const haystack = [f.title, f.affected_asset, f.description].join(" ").toLowerCase();
      if (!haystack.includes(q)) return false;
    }
    return true;
  });

  const approved = statements.some((s) => s.status === "approved");
  const onbSteps = [
    {
      label: "Upload a report",
      hint: "Drag a pentest, audit or scanner report into Documents.",
      done: docs.length > 0,
      tab: "documents" as Tab,
    },
    {
      label: "Ingest & extract findings",
      hint: "Ingest parses the text; extraction turns items into structured findings.",
      done: findings.length > 0,
      tab: "documents" as Tab,
    },
    {
      label: "Group related findings",
      hint: "The pipeline proposes duplicates and attack paths; confirm the ones that hold.",
      done: groups.length > 0 || statements.length > 0,
      tab: "groups" as Tab,
    },
    {
      label: "Generate risk statements",
      hint: "Each confirmed group becomes a business risk statement with a financial range.",
      done: statements.length > 0,
      tab: "statements" as Tab,
    },
    {
      label: "Verify & approve",
      hint: "A reviewer runs the verification pass and approves — only approved risks reach the board.",
      done: approved,
      tab: "review" as Tab,
    },
  ];
  const currentStep = onbSteps.find((s) => !s.done);

  return (
    <div className="page">
      <div className="project-header">
        <button className="ghost" onClick={onBack}>
          ← Projects
        </button>
        <div>
          <h1>{project.name}</h1>
          <div className="subtitle">{project.description || "Security findings to board risk"}</div>
        </div>
      </div>

      {!onboardingDismissed && (
        <div className="card onb-card">
          <div className="onb-head">
            <h2>
              {currentStep
                ? "Get this project board-ready"
                : "Your board pack is ready to download"}
            </h2>
            <button className="ghost onb-dismiss" onClick={() => setOnboardingDismissed(true)}>
              Dismiss
            </button>
          </div>
          {currentStep ? (
            <ol className="onb-steps">
              {onbSteps.map((step, i) => (
                <li
                  key={step.label}
                  className={`onb-step${step.done ? " done" : ""}${
                    step === currentStep ? " current" : ""
                  }`}
                >
                  <span className="onb-num">{step.done ? "✓" : i + 1}</span>
                  <span className="onb-text">
                    <span className="onb-label">{step.label}</span>
                    <span className="onb-hint">{step.hint}</span>
                  </span>
                  {!step.done && (
                    <button
                      className={step === currentStep ? "primary" : "ghost"}
                      onClick={() => setTab(step.tab)}
                    >
                      {step === currentStep ? "Start here" : "Go"}
                    </button>
                  )}
                </li>
              ))}
            </ol>
          ) : (
            <div className="onb-complete">
              At least one risk statement has been approved — the pack is
              board-ready.{" "}
              <button className="primary" onClick={() => setTab("board")}>
                Open Board View
              </button>
            </div>
          )}
          {!approved && onOpenContext && (
            <div className="onb-tip">
              Tip: business context (assets, processes, revenue streams) lets the
              pipeline quantify financial ranges —{" "}
              <button className="link" onClick={onOpenContext}>
                add it before generating statements
              </button>
              .
            </div>
          )}
        </div>
      )}

      <div className="tabs">
        {(["documents", "findings", "groups", "statements", "review", "board"] as Tab[]).map((t) => (
          <button key={t} className={tab === t ? "tab active" : "tab"} onClick={() => setTab(t)}>
            {t === "documents" && `Documents (${docs.length})`}
            {t === "findings" && `Findings (${findings.length})`}
            {t === "groups" && `Groups (${groups.length})`}
            {t === "statements" && `Risk Statements (${statements.length})`}
            {t === "review" && `Review (${pending.length})`}
            {t === "board" && "Board View"}
          </button>
        ))}
      </div>

      {error && <div className="error-banner">{error}</div>}
      {notice && <div className="report-box">{notice}</div>}

      {tab === "documents" && (
        <>
          {canRun && (
            <JiraImportPanel projectId={project.id} onImported={() => void loadAll()} />
          )}
          <div className="card">
            <h2>Documents</h2>
            <div className="subtitle">
              Upload pentest reports, audit findings or scanner output (PDF,
              DOCX, CSV, Burp XML, Qualys CSV). Ingest parses text with
              page/section locations; scanner exports and Jira imports become
              findings directly. Extraction of unstructured reports uses the LLM.
            </div>
            {canRun ? (
              <DropZone disabled={busy === "upload"} onFile={(f) => void upload(f)} />
            ) : (
              <div className="meta">Upload, ingest and extract are analyst/admin actions.</div>
            )}
            {docs.length === 0 ? (
              <div className="empty">No documents uploaded yet.</div>
            ) : (
              <ul className="entity-list doc-list">
                {docs.map((d) => (
                  <li key={d.id} className="doc-row">
                    <span className="doc-main">
                      <FileIcon filename={d.filename} />
                      <span className="doc-info">
                        <span className="doc-name">{d.filename}</span>
                        <DocStepper doc={d} />
                      </span>
                    </span>
                    {canRun && (
                      <span className="actions">
                        {d.status !== "extracted" && (
                          <>
                            {d.page_count == null && (
                              <ActionButton
                                label="Ingest"
                                busy={busy === `ingest-${d.id}`}
                                onClick={() =>
                                  run(`ingest-${d.id}`, () => api(`/api/documents/${d.id}/ingest`, { method: "POST" }), "Ingested.")
                                }
                              />
                            )}
                            <ActionButton
                              label={d.page_count == null ? "Ingest + Extract" : "Extract findings"}
                              variant={d.page_count != null ? "primary" : "ghost"}
                              busy={busy === `extract-${d.id}`}
                              onClick={() =>
                                run(
                                  `extract-${d.id}`,
                                  async () => {
                                    if (d.page_count == null) {
                                      await api(`/api/documents/${d.id}/ingest`, { method: "POST" });
                                    }
                                    await api(`/api/documents/${d.id}/extract`, { method: "POST" });
                                  },
                                  "Findings extracted.",
                                )
                              }
                            />
                          </>
                        )}
                      </span>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </>
      )}

      {tab === "findings" && (
        <div className="card">
          <h2>Extracted findings</h2>
          <div className="subtitle">
            Every finding keeps its source references — page and section in the
            original report. Click a row to see the evidence.
          </div>
          {findings.length === 0 ? (
            <div className="empty">No findings yet. Ingest and extract a document first.</div>
          ) : (
            <>
              <div className="filter-bar">
                <input
                  className="filter-search"
                  value={findingQuery}
                  placeholder="Search title, asset, description…"
                  onChange={(e) => setFindingQuery(e.target.value)}
                />
                <select
                  value={findingSeverity}
                  onChange={(e) => setFindingSeverity(e.target.value)}
                >
                  <option value="all">All severities</option>
                  {severities.map((s) => (
                    <option key={s} value={s}>{s}</option>
                  ))}
                </select>
                <select value={findingDoc} onChange={(e) => setFindingDoc(e.target.value)}>
                  <option value="all">All documents</option>
                  {usedDocIds.map((id) => (
                    <option key={id} value={id}>
                      {docNames.get(id) ?? id}
                    </option>
                  ))}
                </select>
                <span className="meta">
                  {filteredFindings.length} of {findings.length}
                </span>
              </div>
              {filteredFindings.length === 0 ? (
                <div className="empty">No findings match the current filters.</div>
              ) : (
                <div className="finding-list">
                  {filteredFindings.map((f) => (
                    <FindingItem key={f.id} finding={f} />
                  ))}
                </div>
              )}
            </>
          )}
        </div>
      )}

      {tab === "groups" && (
        <div className="card">
          <h2>Finding groups</h2>
          <div className="subtitle">
            The LLM proposes duplicates (same root cause) and attack paths
            (findings that chain into a worse outcome). A reviewer confirms or
            rejects before statements are generated.
          </div>
          {canRun && (
            <ActionButton
              variant="primary"
              label="Propose groups"
              busy={busy === "group"}
              onClick={() =>
                run("group", () => api(`/api/projects/${project.id}/group`, { method: "POST" }), "Groups proposed.")
              }
            />
          )}
          {groups.length === 0 ? (
            <div className="empty">No groups proposed yet.</div>
          ) : (
            <div className="group-list">
              {groups.map((g) => (
                <div className="group-card" key={g.id}>
                  <div className="group-head">
                    <span className={severityBadge(g.combined_severity)}>{g.combined_severity}</span>
                    <span className="badge type-badge">{g.group_type.replace("_", " ")}</span>
                    <span className={statusBadge(g.status)}>{g.status.replace("_", " ")}</span>
                    <span className="meta">
                      {g.finding_ids.length} finding(s):
                      {" "}
                      {g.finding_ids.map((id) => findingTitles.get(id)?.title ?? id).slice(0, 3).join(" · ")}
                      {g.finding_ids.length > 3 && ` +${g.finding_ids.length - 3}`}
                    </span>
                  </div>
                  <div className="rationale">{g.rationale}</div>
                  {g.status === "proposed" && canDecide && (
                    <div className="actions">
                      <ActionButton
                        variant="primary"
                        label="Confirm"
                        busy={busy === `confirm-${g.id}`}
                        onClick={() =>
                          run(`confirm-${g.id}`, () => api(`/api/finding-groups/${g.id}/confirm`, { method: "POST" }), "Group confirmed.")
                        }
                      />
                      <ActionButton
                        label="Reject"
                        busy={busy === `reject-${g.id}`}
                        onClick={() =>
                          run(`reject-${g.id}`, () => api(`/api/finding-groups/${g.id}/reject`, { method: "POST" }), "Group rejected.")
                        }
                      />
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {tab === "statements" && (
        <>
          <div className="card">
            <h2>Risk statements</h2>
            <div className="subtitle">
              Each confirmed group and each ungrouped finding becomes one
              business risk statement with likelihood, impact, a FAIR-style
              financial range and all four decision options.
            </div>
            {canRun && (
              <ActionButton
                variant="primary"
                label="Generate statements"
                busy={busy === "translate"}
                onClick={() =>
                  run("translate", () => api(`/api/projects/${project.id}/translate`, { method: "POST" }), "Statements generated.")
                }
              />
            )}
            {statements.length === 0 && <div className="empty">No statements yet.</div>}
          </div>

          {statements.map((s) =>
            editingId === s.id ? (
              <StatementEditForm
                key={s.id}
                statement={s}
                busy={busy === `edit-${s.id}`}
                onCancel={() => setEditingId("")}
                onSave={(payload) => void saveEdit(s.id, payload)}
              />
            ) : (
            <div className="statement-card" key={s.id}>
              <div className="statement-head">
                <h3>{s.title}</h3>
                <span className={statusBadge(s.status)}>{s.status.replace("_", " ")}</span>
                <span className="meta">v{s.version}</span>
              </div>
              <p className="what">{s.content?.what_could_happen}</p>
              <div className="kv">
                <div><span className="k">Likelihood</span><span className="v">{s.likelihood_level}</span></div>
                <div><span className="k">Confidence</span><span className="v">{s.confidence}</span></div>
                <div><span className="k">Affected function</span><span className="v">{s.content?.business_function_affected || "—"}</span></div>
              </div>
              {s.content?.impact?.financial_range ? (
                <div className="statement-range">
                  <span className="k">Financial exposure (annualized)</span>
                  <RangeBar
                    range={s.content.impact.financial_range}
                    max={Math.max(...statements.map((x) => x.content?.impact?.financial_range?.high ?? 0), 1)}
                  />
                </div>
              ) : (
                <div className="kv">
                  <div><span className="k">Financial exposure</span><span className="v">Not quantified with the context available</span></div>
                </div>
              )}
              {s.content?.impact?.regulatory_exposure && (
                <p className="regulatory">Regulatory: {s.content.impact.regulatory_exposure}</p>
              )}
              <div className="options">
                {(s.content?.decision_options ?? []).map((o) => (
                  <div className="option" key={o.option}>
                    <b>{o.option}</b>
                    <span>{o.cost}</span>
                    <span className="meta">effort {o.effort} · {o.timeline} · residual: {o.residual_risk}</span>
                  </div>
                ))}
              </div>
              {s.missing_context.length > 0 && (
                <div className="chips">
                  {s.missing_context.slice(0, 4).map((m) => (
                    <span className="chip warn" key={m}>{m}</span>
                  ))}
                  {s.missing_context.length > 4 && (
                    <span className="chip">+{s.missing_context.length - 4} more</span>
                  )}
                </div>
              )}
              <div className="statement-actions">
                {canDecide && (
                  <ActionButton
                    label="Run verification"
                    busy={busy === `verify-${s.id}`}
                    onClick={() => void verifyStatement(s.id)}
                  />
                )}
                <button className="ghost" onClick={() => void loadTrace(s.id)}>
                  {trace[s.id]?.length ? "Hide sources" : `Sources (${s.source_finding_ids.length})`}
                </button>
                {canDecide && (
                  <button className="ghost" onClick={() => setEditingId(s.id)}>
                    Edit
                  </button>
                )}
              </div>
              {verification[s.id] && (
                <div className="verify-box">
                  <b>Verification</b>
                  <ul>
                    {verification[s.id].map((v) => (
                      <li key={v.claim_ref}>
                        <span className={`badge verdict-${v.verdict}`}>{v.verdict}</span>{" "}
                        <code>{v.claim_ref}</code> {v.explanation}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {trace[s.id] && (
                <div className="verify-box">
                  <b>Traceability</b>
                  <ul>
                    {trace[s.id].map((t) => (
                      <li key={t.finding_id}>
                        <span className={severityBadge(t.severity_stated)}>{t.severity_stated}</span>{" "}
                        {t.title}
                        <span className="meta">
                          {t.filename}
                          {t.pages.length ? ` · p. ${t.pages.join(", ")}` : ""}
                          {t.sections.length ? ` · § ${t.sections.join(", ")}` : ""}
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
            )
          )}
        </>
      )}
      {tab === "review" && (
        <ReviewTab
          statements={pending}
          canSubmit={canDecide}
          canApprove={canApprove}
          busy={busy}
          onReview={(id, action, comment, acknowledge) =>
            void reviewStatement(id, action, comment, acknowledge)
          }
        />
      )}

      {tab === "board" && <BoardTab projectId={project.id} />}
    </div>
  );
}

function ReviewTab({
  statements,
  canSubmit,
  canApprove,
  busy,
  onReview,
}: {
  statements: StatementRow[];
  canSubmit: boolean;
  canApprove: boolean;
  busy: string;
  onReview: (
    id: string,
    action: "submit" | "approve" | "request_changes",
    comment: string,
    acknowledge: boolean,
  ) => void;
}) {
  const [comments, setComments] = useState<Record<string, string>>({});
  const [ack, setAck] = useState<Record<string, boolean>>({});
  const [verdicts, setVerdicts] = useState<Record<string, VerificationRow[]>>({});

  useEffect(() => {
    let cancelled = false;
    statements.forEach(async (s) => {
      try {
        const detail = await api<StatementRow & { verification: VerificationRow[] }>(
          `/api/risk-statements/${s.id}`,
        );
        if (!cancelled) setVerdicts((v) => ({ ...v, [s.id]: detail.verification }));
      } catch {
        /* detail fetch is best-effort */
      }
    });
    return () => {
      cancelled = true;
    };
  }, [statements]);

  if (statements.length === 0) {
    return (
      <div className="card">
        <h2>Review queue</h2>
        <div className="empty">Nothing waiting for review. Generate statements first.</div>
      </div>
    );
  }

  return (
    <div className="card">
      <h2>Review queue</h2>
      <div className="subtitle">
        Nothing is board-ready until a reviewer approves it. Approval requires a
        verification pass; unsupported claims must be explicitly acknowledged.
      </div>
      {statements.map((s) => {
        const v = verdicts[s.id] ?? [];
        const unsupported = v.filter((r) => r.verdict === "unsupported").length;
        return (
          <div className="review-item" key={s.id}>
            <div className="statement-head">
              <h3>{s.title}</h3>
              <span className={statusBadge(s.status)}>{s.status.replace("_", " ")}</span>
              <span className="meta">
                confidence {s.confidence} · {s.missing_context.length} context gap(s)
              </span>
            </div>
            {v.length > 0 && (
              <div className="verify-box">
                <b>
                  Verification: {v.filter((r) => r.verdict === "supported").length}/{v.length} supported
                  {unsupported > 0 && ` · ${unsupported} unsupported`}
                </b>
                <ul>
                  {v.map((r) => (
                    <li key={r.claim_ref}>
                      <span className={`badge verdict-${r.verdict}`}>{r.verdict}</span>{" "}
                      <code>{r.claim_ref}</code> {r.explanation}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <textarea
              className="review-comment"
              rows={2}
              placeholder="Review comment (recorded in the audit trail)"
              value={comments[s.id] ?? ""}
              onChange={(e) => setComments({ ...comments, [s.id]: e.target.value })}
            />
            <div className="review-actions">
              {canSubmit && s.status !== "in_review" && (
                <button
                  className="ghost"
                  disabled={busy === `review-${s.id}`}
                  onClick={() => onReview(s.id, "submit", comments[s.id] ?? "", false)}
                >
                  Submit for review
                </button>
              )}
              {canApprove && (
                <>
                  {unsupported > 0 && (
                    <label className="ack">
                      <input
                        type="checkbox"
                        checked={ack[s.id] ?? false}
                        onChange={(e) => setAck({ ...ack, [s.id]: e.target.checked })}
                      />
                      Acknowledge {unsupported} unsupported claim(s)
                    </label>
                  )}
                  <button
                    className="primary"
                    disabled={busy === `review-${s.id}`}
                    onClick={() =>
                      onReview(s.id, "approve", comments[s.id] ?? "", ack[s.id] ?? false)
                    }
                  >
                    Approve
                  </button>
                  <button
                    className="ghost"
                    disabled={busy === `review-${s.id}`}
                    onClick={() =>
                      onReview(
                        s.id,
                        "request_changes",
                        comments[s.id] ?? "",
                        false,
                      )
                    }
                  >
                    Request changes
                  </button>
                </>
              )}
            </div>
          </div>
        );
      })}
    </div>
  );
}

function shortMoney(v: number): string {
  if (v >= 1_000_000) return `$${(v / 1_000_000).toFixed(1)}M`;
  if (v >= 1_000) return `$${Math.round(v / 1_000)}K`;
  return `$${v}`;
}

function TrendChart({ timeline }: { timeline: TimelineEvent[] }) {
  const W = 640;
  const H = 200;
  const PAD = { top: 14, right: 18, bottom: 30, left: 62 };
  const innerW = W - PAD.left - PAD.right;
  const innerH = H - PAD.top - PAD.bottom;
  const maxY = Math.max(
    ...timeline.map((e) => e.cumulative.high),
    1,
  );
  const n = timeline.length;
  const x = (i: number) =>
    PAD.left + (n === 1 ? innerW / 2 : (i / (n - 1)) * innerW);
  const y = (v: number) => PAD.top + innerH - (v / maxY) * innerH;

  const band = [
    ...timeline.map((e, i) => `${x(i)},${y(e.cumulative.high)}`),
    ...[...timeline].reverse().map((e, i) => `${x(n - 1 - i)},${y(e.cumulative.low)}`),
  ].join(" ");
  const likelyLine = timeline
    .map((e, i) => `${x(i)},${y(e.cumulative.likely)}`)
    .join(" ");

  const gridValues = [0, Math.round(maxY / 2), maxY];
  const labelEvery = n <= 8 ? 1 : Math.ceil(n / 6);

  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="trend-chart" role="img"
      aria-label="Cumulative approved risk exposure over time">
      {gridValues.map((v) => (
        <g key={v}>
          <line x1={PAD.left} x2={W - PAD.right} y1={y(v)} y2={y(v)}
            className="trend-grid" />
          <text x={PAD.left - 8} y={y(v) + 4} className="trend-axis"
            textAnchor="end">{shortMoney(v)}</text>
        </g>
      ))}
      <polygon points={band} className="trend-band" />
      <polyline points={likelyLine} className="trend-line" />
      {timeline.map((e, i) => (
        <circle key={i} cx={x(i)} cy={y(e.cumulative.likely)} r="4"
          className="trend-dot" />
      ))}
      {timeline.map((e, i) =>
        i % labelEvery === 0 || i === n - 1 ? (
          <text key={`l${i}`} x={x(i)} y={H - 8} className="trend-axis"
            textAnchor="middle">
            {new Date(e.date).toLocaleDateString(undefined,
              { month: "short", year: "2-digit" })}
          </text>
        ) : null,
      )}
    </svg>
  );
}

function TrendSection({ timeline }: { timeline: TimelineEvent[] }) {
  const last = timeline[timeline.length - 1];
  return (
    <div className="card trend-card">
      <h2>Risk trend</h2>
      <div className="subtitle">
        Cumulative financial exposure of approved risk statements over time.
        The shaded band is the low–high FAIR range; the line is the likely
        value.
      </div>
      {timeline.length === 0 ? (
        <div className="empty">No approvals yet — the trend appears as reviewers approve statements.</div>
      ) : (
        <>
          <TrendChart timeline={timeline} />
          <div className="trend-summary">
            <span className="k">Register today</span>
            <span className="v">
              {last.cumulative.count} approved risk{last.cumulative.count === 1 ? "" : "s"}
              {last.cumulative.quantified > 0 &&
                ` · likely exposure ${money(last.cumulative.likely)}/yr (range ${shortMoney(last.cumulative.low)}–${shortMoney(last.cumulative.high)})`}
            </span>
          </div>
          <ul className="trend-events">
            {timeline.map((e, i) => (
              <li key={i}>
                <span className="trend-date">
                  {new Date(e.date).toLocaleDateString()}
                </span>
                <span className="trend-title">{e.title}</span>
                <span className="meta">
                  {e.cumulative.count} approved
                  {e.financial_range
                    ? ` · +${shortMoney(e.financial_range.likely)} likely/yr`
                    : " · not quantified"}
                </span>
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}

function BoardTab({ projectId }: { projectId: string }) {
  const [summary, setSummary] = useState<BoardSummary | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");

  const load = useCallback(async () => {
    setError("");
    try {
      setSummary(await api<BoardSummary>(`/api/projects/${projectId}/board-summary`));
    } catch (e) {
      setError((e as Error).message);
    }
  }, [projectId]);

  useEffect(() => {
    void load();
  }, [load]);

  async function fetchPack(format: "pdf" | "docx") {
    setBusy(format);
    setError("");
    try {
      await download(
        `/api/projects/${projectId}/board-pack?file_format=${format}`,
        `board-pack.${format}`,
      );
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy("");
    }
  }

  if (error) return <div className="error-banner">{error}</div>;
  if (!summary) return <div className="empty">Loading board summary…</div>;

  const counts = summary.counts;
  const maxExposure = Math.max(
    ...summary.risks.map((r) => r.financial_range?.high ?? 0),
    1,
  );
  const reviewers = [...new Set(summary.risks.map((r) => r.approved_by).filter(Boolean))];

  return (
    <>
      <div className="card board-head">
        <div className="board-title-row">
          <div>
            <h2>Board Risk Summary</h2>
            <div className="subtitle">
              {summary.project_name} · generated {new Date(summary.generated_at).toLocaleDateString()}
              {reviewers.length > 0 && ` · reviewed by ${reviewers.join(", ")}`}
            </div>
          </div>
          <div className="board-actions">
            <button
              className="primary"
              disabled={!summary.board_ready || busy === "pdf"}
              onClick={() => void fetchPack("pdf")}
            >
              {busy === "pdf" ? "Preparing…" : "Download PDF"}
            </button>
            <button
              className="ghost"
              disabled={!summary.board_ready || busy === "docx"}
              onClick={() => void fetchPack("docx")}
            >
              {busy === "docx" ? "Preparing…" : "Download DOCX"}
            </button>
          </div>
        </div>

        <div className="stat-row">
          <div className="stat">
            <span className="stat-value">{counts.findings}</span>
            <span className="stat-label">Source findings</span>
          </div>
          <div className="stat">
            <span className="stat-value">{counts.confirmed_groups}</span>
            <span className="stat-label">Confirmed groups</span>
          </div>
          <div className="stat ok">
            <span className="stat-value">{counts.statements_approved}</span>
            <span className="stat-label">Approved risks</span>
          </div>
          <div className="stat warn">
            <span className="stat-value">{counts.statements_pending}</span>
            <span className="stat-label">Pending review</span>
          </div>
        </div>

        {!summary.board_ready && (
          <div className="error-banner">
            No approved risk statements yet — nothing is board-ready until a
            reviewer approves at least one statement.
          </div>
        )}
      </div>

      <TrendSection timeline={summary.timeline} />

      {summary.risks.length === 0 && (
        <div className="card">
          <div className="empty">No approved risks to show yet.</div>
        </div>
      )}

      {summary.risks.map((r, i) => (
        <div className="board-card" key={r.statement_id}>
          <div className="board-rank">{i + 1}</div>
          <div className="board-body">
            <div className="statement-head">
              <h3>{r.title}</h3>
              <LikelihoodDots level={r.likelihood_level} />
              <span className="badge sev-high">{r.likelihood_level} likelihood</span>
              <span className="badge">{r.confidence} confidence</span>
              <span className="meta">
                {r.verification.supported}/{r.verification.claims} claims supported ·{" "}
                {r.source_finding_count} source finding(s)
              </span>
            </div>
            <p className="what">{r.what_could_happen}</p>
            <div className="board-grid">
              <div className="board-cell">
                <span className="k">Impact</span>
                <span className="v">{r.impact_qualitative}</span>
              </div>
              <div className="board-cell">
                <span className="k">Financial exposure (annualized)</span>
                {r.financial_range ? (
                  <RangeBar range={r.financial_range} max={maxExposure} />
                ) : (
                  <span className="v muted-v">Not quantified with the context available</span>
                )}
              </div>
            </div>
            {r.regulatory_exposure && (
              <p className="regulatory">Regulatory: {r.regulatory_exposure}</p>
            )}
            {r.missing_context.length > 0 && (
              <div className="chips">
                {r.missing_context.slice(0, 4).map((m) => (
                  <span className="chip warn" key={m}>
                    {m}
                  </span>
                ))}
                {r.missing_context.length > 4 && (
                  <span className="chip">+{r.missing_context.length - 4} more</span>
                )}
              </div>
            )}
            <details className="board-options">
              <summary>Decision options</summary>
              <div className="options">
                {r.decision_options.map((o) => (
                  <div className="option" key={o.option}>
                    <b>{o.option}</b>
                    <span>{o.cost}</span>
                    <span className="meta">
                      effort {o.effort} · {o.timeline} · residual: {o.residual_risk}
                    </span>
                  </div>
                ))}
              </div>
            </details>
          </div>
        </div>
      ))}
    </>
  );
}
