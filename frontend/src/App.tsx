import { useEffect, useState } from "react";
import { api, clearToken, getRole, getToken, login } from "./api";
import AuditCommitteePage from "./pages/AuditCommitteePage";
import ContextPage from "./pages/ContextPage";
import IncidentsPage from "./pages/IncidentsPage";
import ProjectPage from "./pages/ProjectPage";

interface Project {
  id: string;
  name: string;
  description: string;
}

export function Logo({ size = 24 }: { size?: number }) {
  return (
    <svg
      className="logo"
      width={size}
      height={size}
      viewBox="0 0 32 32"
      aria-hidden="true"
    >
      <rect width="32" height="32" rx="7" fill="#0f2a43" />
      <circle cx="13" cy="13" r="6.5" fill="none" stroke="#60a5fa" strokeWidth="2.5" />
      <circle cx="13" cy="13" r="1.8" fill="#60a5fa" />
      <path d="M17.5 17.5 L25 25" stroke="#60a5fa" strokeWidth="2.5" strokeLinecap="round" />
    </svg>
  );
}

export default function App() {
  const [token, setToken] = useState(getToken());
  const [email, setEmail] = useState("");
  const [signedInAs, setSignedInAs] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [view, setView] = useState<"projects" | "context" | "incidents" | "audit">("projects");
  const [projects, setProjects] = useState<Project[]>([]);
  const [selected, setSelected] = useState<Project | null>(null);
  const [newName, setNewName] = useState("");
  const [newDescription, setNewDescription] = useState("");
  const [creating, setCreating] = useState(false);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    try {
      setToken(await login(email, password));
      setSignedInAs(email);
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function loadProjects() {
    try {
      setProjects(await api<Project[]>("/api/projects"));
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function createProject(e: React.FormEvent) {
    e.preventDefault();
    setCreating(true);
    setError("");
    try {
      const project = await api<Project>("/api/projects", {
        method: "POST",
        body: JSON.stringify({ name: newName, description: newDescription }),
      });
      setNewName("");
      setNewDescription("");
      await loadProjects();
      setSelected(project);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setCreating(false);
    }
  }

  async function deleteProject(project: Project) {
    const confirmed = window.confirm(
      `Delete "${project.name}"? This permanently removes its documents, ` +
        "findings, groups and risk statements. This cannot be undone.",
    );
    if (!confirmed) return;
    setError("");
    try {
      await api(`/api/projects/${project.id}`, { method: "DELETE" });
      if (selected?.id === project.id) setSelected(null);
      await loadProjects();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function openProjectById(projectId: string) {
    setError("");
    try {
      let list = projects;
      if (!list.some((p) => p.id === projectId)) {
        list = await api<Project[]>("/api/projects");
        setProjects(list);
      }
      const project = list.find((p) => p.id === projectId);
      if (project) setSelected(project);
    } catch (err) {
      setError((err as Error).message);
    }
  }

  useEffect(() => {
    if (token) void loadProjects();
  }, [token]);

  if (!token) {
    return (
      <div className="login-wrap">
        <div className="login-brand">
          <Logo size={34} />
          <h1>Executive Board Lens</h1>
        </div>
        <p className="login-sub">Technical security findings, translated into board-ready risk.</p>
        <form onSubmit={handleLogin}>
          <input
            type="email"
            placeholder="Work email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            autoComplete="username"
          />
          <input
            type="password"
            placeholder="Password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
          />
          <button className="primary" type="submit">
            Sign in
          </button>
          {error && <div className="error-banner">{error}</div>}
        </form>
      </div>
    );
  }

  if (selected) {
    return (
      <ProjectPage
        project={selected}
        onBack={() => {
          setSelected(null);
          setView("projects");
          void loadProjects();
        }}
        onOpenContext={() => {
          setSelected(null);
          setView("context");
        }}
      />
    );
  }

  return (
    <>
      <div className="topbar">
        <span className="brand">
          <Logo />
          Executive Board Lens
        </span>
        <nav>
          <button
            className={view === "projects" ? "active" : ""}
            onClick={() => setView("projects")}
          >
            Projects
          </button>
          <button
            className={view === "incidents" ? "active" : ""}
            onClick={() => setView("incidents")}
          >
            Incidents
          </button>
          <button
            className={view === "audit" ? "active" : ""}
            onClick={() => setView("audit")}
          >
            Audit Committee
          </button>
          <button
            className={view === "context" ? "active" : ""}
            onClick={() => setView("context")}
          >
            Business Context
          </button>
        </nav>
        <span className="spacer" />
        {signedInAs && (
          <span className="user-chip">
            <span className="dot" />
            {signedInAs}
          </span>
        )}
        <button
          className="logout"
          onClick={() => {
            clearToken();
            setToken(null);
            setProjects([]);
            setSelected(null);
            setSignedInAs("");
          }}
        >
          Sign out
        </button>
      </div>
      {error && view === "projects" && <div className="error-banner">{error}</div>}
      {view === "context" ? (
        <ContextPage />
      ) : view === "incidents" ? (
        <IncidentsPage onOpenProject={openProjectById} />
      ) : view === "audit" ? (
        <AuditCommitteePage />
      ) : (
        <div className="page">
          {projects.length === 0 && (
            <div className="card welcome">
              <h2>Welcome to Executive Board Lens</h2>
              <div className="subtitle">
                Turn technical security reports into board-ready risk, with every
                number traceable back to its source.
              </div>
              <ol className="welcome-flow">
                <li>
                  <span className="wf-num">1</span>
                  <span>
                    <b>Upload a report</b>
                    Pentest, audit or scanner output — PDF, DOCX or CSV.
                  </span>
                </li>
                <li>
                  <span className="wf-num">2</span>
                  <span>
                    <b>Review translated risk</b>
                    Findings become business risk statements with financial
                    ranges and decision options — nothing is board-ready until
                    a reviewer approves it.
                  </span>
                </li>
                <li>
                  <span className="wf-num">3</span>
                  <span>
                    <b>Export the board pack</b>
                    A one-page branded summary your board can act on.
                  </span>
                </li>
              </ol>
            </div>
          )}
          <div className="card">
            <h2>{projects.length === 0 ? "Create your first project" : "Projects"}</h2>
            <div className="subtitle">Open a project to run the findings-to-risk pipeline</div>
            {projects.length === 0 ? (
              <div className="empty">
                {getRole() === "viewer"
                  ? "No projects yet — an analyst or admin needs to create the first one."
                  : "Start by creating a project for your first assessment."}
              </div>
            ) : (
              <ul className="entity-list">
                {projects.map((p) => (
                  <li key={p.id} className="clickable" onClick={() => setSelected(p)}>
                    <span>
                      {p.name}
                      {p.description && <span className="meta">{p.description}</span>}
                    </span>
                    <span className="actions">
                      <span className="meta">Open →</span>
                      {getRole() === "admin" && (
                        <button
                          className="ghost danger"
                          onClick={(e) => {
                            e.stopPropagation();
                            void deleteProject(p);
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
            {(getRole() === "admin" || getRole() === "analyst") && (
              <form
                className="inline new-project"
                onSubmit={(e) => {
                  e.preventDefault();
                  void createProject(e);
                }}
              >
                <div className="field">
                  <label>Project name</label>
                  <input
                    value={newName}
                    placeholder="Q4 external pentest"
                    required
                    maxLength={255}
                    onChange={(e) => setNewName(e.target.value)}
                  />
                </div>
                <div className="field wide">
                  <label>Description</label>
                  <input
                    value={newDescription}
                    placeholder="Scope, client, quarter…"
                    onChange={(e) => setNewDescription(e.target.value)}
                  />
                </div>
                <button className="primary" type="submit" disabled={creating}>
                  {creating ? "Creating…" : projects.length === 0 ? "Create project" : "New project"}
                </button>
              </form>
            )}
          </div>
        </div>
      )}
    </>
  );
}
