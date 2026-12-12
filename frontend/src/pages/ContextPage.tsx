import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../api";

interface Field {
  name: string;
  label: string;
  type?: "text" | "number" | "textarea";
  required?: boolean;
  placeholder?: string;
}

interface Section {
  title: string;
  subtitle: string;
  endpoint: string;
  fields: Field[];
  display: (item: Record<string, unknown>) => string;
  meta: (item: Record<string, unknown>) => string;
}

const SECTIONS: Section[] = [
  {
    title: "Assets",
    subtitle: "Systems, applications and infrastructure that findings can map to",
    endpoint: "/api/context/assets",
    fields: [
      { name: "name", label: "Name", required: true, placeholder: "Payment API" },
      { name: "criticality", label: "Criticality", placeholder: "high / medium / low" },
      { name: "owner", label: "Owner", placeholder: "Team or person" },
      { name: "description", label: "Description", type: "textarea" },
    ],
    display: (i) => String(i.name),
    meta: (i) =>
      [i.criticality, i.owner].filter(Boolean).map(String).join(" · ") || "no criticality set",
  },
  {
    title: "Business Processes",
    subtitle: "What the business does that depends on these assets",
    endpoint: "/api/context/processes",
    fields: [
      { name: "name", label: "Name", required: true, placeholder: "Order fulfilment" },
      { name: "owner", label: "Owner" },
      { name: "description", label: "Description", type: "textarea" },
    ],
    display: (i) => String(i.name),
    meta: (i) => String(i.owner || "no owner"),
  },
  {
    title: "Revenue Streams",
    subtitle: "Annual value ranges (whole currency units, e.g. dollars)",
    endpoint: "/api/context/revenue-streams",
    fields: [
      { name: "name", label: "Name", required: true, placeholder: "Online sales" },
      { name: "currency", label: "Currency", placeholder: "USD" },
      { name: "annual_value_low", label: "Low", type: "number" },
      { name: "annual_value_likely", label: "Likely", type: "number" },
      { name: "annual_value_high", label: "High", type: "number" },
    ],
    display: (i) => String(i.name),
    meta: (i) => {
      const fmt = (v: unknown) =>
        typeof v === "number" ? `$${(v / 1_000_000).toFixed(1)}M` : "–";
      return `${fmt(i.annual_value_low)} / ${fmt(i.annual_value_likely)} / ${fmt(i.annual_value_high)} ${i.currency ?? ""}`;
    },
  },
  {
    title: "Data Types",
    subtitle: "Classes of data the business holds",
    endpoint: "/api/context/data-types",
    fields: [
      { name: "name", label: "Name", required: true, placeholder: "Customer PII" },
      { name: "description", label: "Description", type: "textarea" },
    ],
    display: (i) => String(i.name),
    meta: () => "",
  },
  {
    title: "Regulations",
    subtitle: "Regulatory regimes that apply, with disclosure requirements",
    endpoint: "/api/context/regulations",
    fields: [
      { name: "name", label: "Name", required: true, placeholder: "GDPR" },
      { name: "disclosure_requirements", label: "Disclosure requirements", type: "textarea" },
    ],
    display: (i) => String(i.name),
    meta: (i) => (i.disclosure_requirements ? "disclosure requirements set" : "no requirements set"),
  },
  {
    title: "Risk Appetite",
    subtitle: "How much risk the business will accept, by dimension",
    endpoint: "/api/context/risk-appetite",
    fields: [
      { name: "dimension", label: "Dimension", required: true, placeholder: "financial" },
      { name: "threshold", label: "Threshold", required: true, placeholder: "up to $2M single loss" },
      { name: "description", label: "Description", type: "textarea" },
    ],
    display: (i) => String(i.dimension),
    meta: (i) => String(i.threshold || ""),
  },
  {
    title: "Materiality Thresholds",
    subtitle: "Levels at which risk becomes material to the business",
    endpoint: "/api/context/materiality",
    fields: [
      { name: "dimension", label: "Dimension", required: true, placeholder: "financial" },
      { name: "value", label: "Value", required: true, placeholder: "$1.5M" },
    ],
    display: (i) => String(i.dimension),
    meta: (i) => String(i.value || ""),
  },
];

interface ImportReport {
  created: Record<string, number>;
  updated: Record<string, number>;
  links_created: number;
  errors: string[];
}

function ContextSection({ section }: { section: Section }) {
  const [items, setItems] = useState<Record<string, unknown>[]>([]);
  const [form, setForm] = useState<Record<string, string>>({});
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      setItems(await api<Record<string, unknown>[]>(section.endpoint));
    } catch (e) {
      setError((e as Error).message);
    }
  }, [section.endpoint]);

  useEffect(() => {
    void load();
  }, [load]);

  async function add() {
    setBusy(true);
    setError("");
    try {
      const payload: Record<string, unknown> = {};
      for (const field of section.fields) {
        const value = form[field.name] ?? "";
        if (field.type === "number") {
          payload[field.name] = value === "" ? null : Number(value);
        } else {
          payload[field.name] = value;
        }
      }
      await api(section.endpoint, { method: "POST", body: JSON.stringify(payload) });
      setForm({});
      await load();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function remove(id: string) {
    setError("");
    try {
      await api(`${section.endpoint}/${id}`, { method: "DELETE" });
      await load();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  return (
    <div className="card">
      <h2>{section.title}</h2>
      <div className="subtitle">{section.subtitle}</div>
      {error && <div className="error-banner">{error}</div>}
      {items.length === 0 ? (
        <div className="empty">Nothing added yet.</div>
      ) : (
        <ul className="entity-list">
          {items.map((item) => (
            <li key={String(item.id)}>
              <span>
                {section.display(item)}
                {section.meta(item) && <span className="meta">{section.meta(item)}</span>}
              </span>
              <span className="actions">
                <button className="ghost danger" onClick={() => void remove(String(item.id))}>
                  Remove
                </button>
              </span>
            </li>
          ))}
        </ul>
      )}
      <form
        className="inline"
        onSubmit={(e) => {
          e.preventDefault();
          void add();
        }}
      >
        {section.fields.map((field) => (
          <div className={`field${field.type === "textarea" ? " wide" : ""}`} key={field.name}>
            <label>{field.label}</label>
            {field.type === "textarea" ? (
              <textarea
                rows={2}
                value={form[field.name] ?? ""}
                placeholder={field.placeholder}
                onChange={(e) => setForm({ ...form, [field.name]: e.target.value })}
              />
            ) : (
              <input
                type={field.type ?? "text"}
                value={form[field.name] ?? ""}
                placeholder={field.placeholder}
                required={field.required}
                onChange={(e) => setForm({ ...form, [field.name]: e.target.value })}
              />
            )}
          </div>
        ))}
        <button className="primary" type="submit" disabled={busy}>
          Add
        </button>
      </form>
    </div>
  );
}

interface OrgProfile {
  id?: string;
  name: string;
}

function OrganizationCard() {
  const [name, setName] = useState("");
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api<OrgProfile>("/api/context/organization")
      .then((org) => setName(org.name ?? ""))
      .catch((e) => setError((e as Error).message));
  }, []);

  async function save() {
    setBusy(true);
    setError("");
    setSaved(false);
    try {
      await api("/api/context/organization", {
        method: "PUT",
        body: JSON.stringify({ name }),
      });
      setSaved(true);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card">
      <h2>Organization</h2>
      <div className="subtitle">
        Your organization's name — it brands the cover page and footers of the
        board pack PDF and DOCX exports.
      </div>
      {error && <div className="error-banner">{error}</div>}
      <form
        className="inline"
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        <div className="field">
          <label>Organization name</label>
          <input
            type="text"
            value={name}
            placeholder="Meridian Retail Group"
            required
            onChange={(e) => setName(e.target.value)}
          />
        </div>
        <button className="primary" type="submit" disabled={busy}>
          {busy ? "Saving…" : "Save"}
        </button>
        {saved && <span className="saved-note">Saved</span>}
      </form>
    </div>
  );
}

interface CommitteeMember {
  id: string;
  name: string;
  role: string;
  email: string;
}

function DisclosureCommitteeCard() {
  const [members, setMembers] = useState<CommitteeMember[]>([]);
  const [name, setName] = useState("");
  const [role, setRole] = useState("");
  const [email, setEmail] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api<CommitteeMember[]>("/api/context/disclosure-committee")
      .then(setMembers)
      .catch((e) => setError((e as Error).message));
  }, []);

  async function add(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api("/api/context/disclosure-committee", {
        method: "POST",
        body: JSON.stringify({ name, role, email }),
      });
      setName("");
      setRole("");
      setEmail("");
      setMembers(await api<CommitteeMember[]>("/api/context/disclosure-committee"));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function remove(id: string) {
    setError("");
    try {
      await api(`/api/context/disclosure-committee/${id}`, { method: "DELETE" });
      setMembers(await api<CommitteeMember[]>("/api/context/disclosure-committee"));
    } catch (e) {
      setError((e as Error).message);
    }
  }

  return (
    <div className="card">
      <h2>Disclosure Committee</h2>
      <div className="subtitle">
        Who convenes when a security incident may be material — legal, finance,
        security and IR leadership. Recorded so determination decisions have a
        documented trail.
      </div>
      {error && <div className="error-banner">{error}</div>}
      {members.length === 0 ? (
        <div className="empty">No committee members yet.</div>
      ) : (
        <ul className="entity-list">
          {members.map((m) => (
            <li key={m.id}>
              <span>
                {m.name}
                {(m.role || m.email) && (
                  <span className="meta">
                    {[m.role, m.email].filter(Boolean).join(" · ")}
                  </span>
                )}
              </span>
              <span className="actions">
                <button className="ghost danger" onClick={() => void remove(m.id)}>
                  Remove
                </button>
              </span>
            </li>
          ))}
        </ul>
      )}
      <form
        className="inline"
        onSubmit={(e) => {
          void add(e);
        }}
      >
        <div className="field">
          <label>Name</label>
          <input
            value={name}
            placeholder="Maria Chen"
            required
            maxLength={255}
            onChange={(e) => setName(e.target.value)}
          />
        </div>
        <div className="field">
          <label>Role</label>
          <input
            value={role}
            placeholder="General Counsel"
            maxLength={255}
            onChange={(e) => setRole(e.target.value)}
          />
        </div>
        <div className="field">
          <label>Email</label>
          <input
            type="email"
            value={email}
            placeholder="maria@example.com"
            maxLength={255}
            onChange={(e) => setEmail(e.target.value)}
          />
        </div>
        <button className="primary" type="submit" disabled={busy}>
          Add
        </button>
      </form>
    </div>
  );
}

export default function ContextPage() {
  const [report, setReport] = useState<ImportReport | null>(null);
  const [error, setError] = useState("");
  const fileRef = useRef<HTMLInputElement>(null);

  async function importFile(file: File) {
    setError("");
    setReport(null);
    try {
      const body = new FormData();
      body.append("file", file);
      setReport(await api<ImportReport>("/api/context/import", { method: "POST", body }));
    } catch (e) {
      setError((e as Error).message);
    }
  }

  return (
    <div className="page">
      <OrganizationCard />
      <DisclosureCommitteeCard />
      <div className="card">
        <h2>Import business context</h2>
        <div className="subtitle">
          Upload a JSON file (entities + links by name) or a CSV file (rows with a
          "type" column). Imports are idempotent — re-uploading updates in place.
        </div>
        {error && <div className="error-banner">{error}</div>}
        <input
          ref={fileRef}
          type="file"
          accept=".json,.csv"
          onChange={(e) => {
            const file = e.target.files?.[0];
            if (file) void importFile(file);
            if (fileRef.current) fileRef.current.value = "";
          }}
        />
        {report && (
          <div className="report-box">
            <b>Import complete.</b>
            <ul>
              <li>Created: {JSON.stringify(report.created)}</li>
              <li>Updated: {JSON.stringify(report.updated)}</li>
              <li>Links created: {report.links_created}</li>
              {report.errors.length > 0 && (
                <li style={{ color: "var(--danger)" }}>
                  Errors: <code>{report.errors.join(" | ")}</code>
                </li>
              )}
            </ul>
          </div>
        )}
      </div>
      {SECTIONS.map((section) => (
        <ContextSection key={section.endpoint} section={section} />
      ))}
    </div>
  );
}
