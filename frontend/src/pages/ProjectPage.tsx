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
}

interface FindingRow {
  id: string;
  title: string;
  severity_stated: string;
  affected_asset: string;
  cvss_score: number | null;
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

export default function ProjectPage({
  project,
  onBack,
}: {
  project: { id: string; name: string; description: string };
  onBack: () => void;
}) {
  const [tab, setTab] = useState<Tab>("documents");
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
        <div className="card">
          <h2>Documents</h2>
          <div className="subtitle">
            Upload pentest reports, audit findings or scanner output (PDF, DOCX, CSV).
            Ingest parses text with page/section locations; extraction turns items
            into structured findings via the LLM.
          </div>
          <div className="row">
            <input
              type="file"
              accept=".pdf,.docx,.csv"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) void upload(file);
                e.target.value = "";
              }}
            />
            {canRun && <span className="meta">Upload, ingest and extract are analyst/admin actions.</span>}
          </div>
          {docs.length === 0 ? (
            <div className="empty">No documents uploaded yet.</div>
          ) : (
            <ul className="entity-list">
              {docs.map((d) => (
                <li key={d.id}>
                  <span>
                    {d.filename}
                    <span className="meta">
                      {d.status}
                      {d.injection_flags.length > 0 && ` · ${d.injection_flags.length} injection flag(s)`}
                      {d.page_count != null && ` · ${d.page_count} pages`}
                    </span>
                  </span>
                  {canRun && (
                    <span className="actions">
                      <ActionButton
                        label="Ingest"
                        busy={busy === `ingest-${d.id}`}
                        onClick={() =>
                          run(`ingest-${d.id}`, () => api(`/api/documents/${d.id}/ingest`, { method: "POST" }), "Ingested.")
                        }
                      />
                      <ActionButton
                        label="Extract findings"
                        busy={busy === `extract-${d.id}`}
                        onClick={() =>
                          run(`extract-${d.id}`, () => api(`/api/documents/${d.id}/extract`, { method: "POST" }), "Findings extracted.")
                        }
                      />
                    </span>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {tab === "findings" && (
        <div className="card">
          <h2>Extracted findings</h2>
          <div className="subtitle">
            Every finding keeps its source references — page and section in the
            original report.
          </div>
          {findings.length === 0 ? (
            <div className="empty">No findings yet. Ingest and extract a document first.</div>
          ) : (
            <ul className="entity-list">
              {findings.map((f) => (
                <li key={f.id}>
                  <span>
                    <span className={severityBadge(f.severity_stated)}>{f.severity_stated}</span>{" "}
                    {f.title}
                    <span className="meta">
                      {f.affected_asset}
                      {f.cvss_score != null && ` · CVSS ${f.cvss_score}`}
                      {f.evidence_redacted && " · evidence redacted"}
                      {f.source_ref.pages?.length ? ` · p. ${f.source_ref.pages.join(", ")}` : ""}
                      {f.source_ref.sections?.length ? ` · § ${f.source_ref.sections.join(", ")}` : ""}
                    </span>
                  </span>
                </li>
              ))}
            </ul>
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

          {statements.map((s) => (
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
                <div>
                  <span className="k">Financial exposure</span>
                  <span className="v">
                    {s.content?.impact?.financial_range
                      ? `${money(s.content.impact.financial_range.low)} – ${money(s.content.impact.financial_range.likely)} – ${money(s.content.impact.financial_range.high)} / yr (${s.content.impact.financial_range.confidence} confidence)`
                      : "Not quantified with the context available"}
                  </span>
                </div>
                <div><span className="k">Affected function</span><span className="v">{s.content?.business_function_affected || "—"}</span></div>
              </div>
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
          ))}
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
  return (
    <>
      <div className="card board-head">
        <h2>Board Risk Summary</h2>
        <div className="subtitle">
          {summary.project_name} · generated {new Date(summary.generated_at).toLocaleDateString()} ·
          {" "}{counts.statements_approved} approved risk{counts.statements_approved === 1 ? "" : "s"} from{" "}
          {counts.findings} findings ({counts.statements_pending} pending review)
        </div>
        <div className="row">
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
          <span className="meta">
            Approved by{" "}
            {summary.risks.length > 0
              ? [...new Set(summary.risks.map((r) => r.approved_by).filter(Boolean))].join(", ")
              : "—"}
          </span>
        </div>
        {!summary.board_ready && (
          <div className="error-banner">
            No approved risk statements yet — nothing is board-ready until a
            reviewer approves at least one statement.
          </div>
        )}
      </div>

      {summary.risks.map((r, i) => (
        <div className="statement-card board-risk" key={r.statement_id}>
          <div className="statement-head">
            <h3>
              {i + 1}. {r.title}
            </h3>
            <span className="badge sev-high">{r.likelihood_level} likelihood</span>
            <span className="badge">{r.confidence} confidence</span>
            <span className="meta">
              verification {r.verification.supported}/{r.verification.claims} · {r.source_finding_count} source finding(s)
            </span>
          </div>
          <p className="what">{r.what_could_happen}</p>
          <div className="kv">
            <div>
              <span className="k">Impact</span>
              <span className="v">{r.impact_qualitative}</span>
            </div>
            <div>
              <span className="k">Financial exposure</span>
              <span className="v">
                {r.financial_range
                  ? `${money(r.financial_range.low)} – ${money(r.financial_range.likely)} – ${money(r.financial_range.high)} / yr (${r.financial_range.confidence})`
                  : "Not quantified"}
              </span>
            </div>
          </div>
          {r.regulatory_exposure && (
            <p className="regulatory">Regulatory: {r.regulatory_exposure}</p>
          )}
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
          {r.missing_context.length > 0 && (
            <div className="chips">
              {r.missing_context.slice(0, 4).map((m) => (
                <span className="chip warn" key={m}>
                  {m}
                </span>
              ))}
            </div>
          )}
        </div>
      ))}
    </>
  );
}
