import { useEffect, useState } from "react";
import { api, clearToken, getToken, login } from "./api";
import ContextPage from "./pages/ContextPage";
import ProjectPage from "./pages/ProjectPage";

interface Project {
  id: string;
  name: string;
  description: string;
}

export default function App() {
  const [token, setToken] = useState(getToken());
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [view, setView] = useState<"projects" | "context">("projects");
  const [projects, setProjects] = useState<Project[]>([]);
  const [selected, setSelected] = useState<Project | null>(null);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    try {
      setToken(await login(email, password));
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

  useEffect(() => {
    if (token) void loadProjects();
  }, [token]);

  if (!token) {
    return (
      <div className="login-wrap">
        <h1>AI Board Lens</h1>
        <form onSubmit={handleLogin}>
          <input
            placeholder="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
          />
          <input
            type="password"
            placeholder="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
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
      />
    );
  }

  return (
    <>
      <div className="topbar">
        <span className="brand">AI Board Lens</span>
        <nav>
          <button
            className={view === "projects" ? "active" : ""}
            onClick={() => setView("projects")}
          >
            Projects
          </button>
          <button
            className={view === "context" ? "active" : ""}
            onClick={() => setView("context")}
          >
            Business Context
          </button>
        </nav>
        <span className="spacer" />
        <button
          className="logout"
          onClick={() => {
            clearToken();
            setToken(null);
            setProjects([]);
            setSelected(null);
          }}
        >
          Sign out
        </button>
      </div>
      {error && view === "projects" && <div className="error-banner">{error}</div>}
      {view === "context" ? (
        <ContextPage />
      ) : (
        <div className="page">
          <div className="card">
            <h2>Projects</h2>
            <div className="subtitle">Open a project to run the findings-to-risk pipeline</div>
            {projects.length === 0 ? (
              <div className="empty">No projects in this tenant yet.</div>
            ) : (
              <ul className="entity-list">
                {projects.map((p) => (
                  <li key={p.id} className="clickable" onClick={() => setSelected(p)}>
                    <span>
                      {p.name}
                      {p.description && <span className="meta">{p.description}</span>}
                    </span>
                    <span className="meta">Open →</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}
    </>
  );
}
