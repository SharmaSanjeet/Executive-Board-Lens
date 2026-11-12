import { useState } from "react";

interface Project {
  id: string;
  name: string;
  description: string;
}

async function api<T>(path: string, token: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(path, {
    ...init,
    headers: {
      ...(init?.headers ?? {}),
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
  });
  if (!resp.ok) throw new Error(`${resp.status} ${await resp.text()}`);
  return resp.json();
}

export default function App() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [token, setToken] = useState(localStorage.getItem("token"));
  const [projects, setProjects] = useState<Project[]>([]);
  const [error, setError] = useState("");

  async function login(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    const resp = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ username: email, password }),
    });
    if (!resp.ok) {
      setError("Login failed");
      return;
    }
    const body = await resp.json();
    localStorage.setItem("token", body.access_token);
    setToken(body.access_token);
  }

  async function loadProjects() {
    setProjects(await api<Project[]>("/api/projects", token!));
  }

  if (!token) {
    return (
      <div style={{ maxWidth: 360, margin: "10rem auto", fontFamily: "sans-serif" }}>
        <h1>AI Board Lens</h1>
        <form onSubmit={login}>
          <input
            placeholder="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            style={{ display: "block", width: "100%", marginBottom: 8, padding: 8 }}
          />
          <input
            type="password"
            placeholder="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            style={{ display: "block", width: "100%", marginBottom: 8, padding: 8 }}
          />
          <button type="submit" style={{ padding: "8px 16px" }}>
            Sign in
          </button>
          {error && <p style={{ color: "crimson" }}>{error}</p>}
        </form>
      </div>
    );
  }

  return (
    <div style={{ maxWidth: 720, margin: "4rem auto", fontFamily: "sans-serif" }}>
      <h1>AI Board Lens</h1>
      <button onClick={loadProjects}>Load projects</button>
      <ul>
        {projects.map((p) => (
          <li key={p.id}>{p.name}</li>
        ))}
      </ul>
    </div>
  );
}
