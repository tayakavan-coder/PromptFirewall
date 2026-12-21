
import React, { useEffect, useMemo, useState } from "react";
import { motion, AnimatePresence } from "framer-motion";
import {
  Activity, Shield, ShieldCheck, ShieldAlert, LayoutDashboard,
  ScanLine, History, Radar, Users, Settings, Bell, Search,
  UploadCloud, FileText, LockKeyhole, Zap, Cpu, Globe,
  ChevronRight, ChevronDown, Menu, X, RefreshCw, LogOut,
  CheckCircle2, AlertTriangle, XCircle, ArrowUpRight,
  Terminal, Eye, Clock3, Sparkles, Send, Trash2, Download,
  Server, Fingerprint, Database, CircleHelp, Moon, Sun,
  MoreHorizontal, Gauge, ShieldX
} from "lucide-react";
import {
  ResponsiveContainer, AreaChart, Area, CartesianGrid,
  XAxis, YAxis, Tooltip, PieChart, Pie, Cell
} from "recharts";
import { Canvas } from "@react-three/fiber";
import { Float, OrbitControls, Sphere, MeshDistortMaterial, Stars } from "@react-three/drei";
import "./App.css";

const API = import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";

async function api(path, options = {}, token = "") {
  const headers = { ...(options.headers || {}) };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (!(options.body instanceof FormData) && options.body) {
    headers["Content-Type"] = "application/json";
  }

  const response = await fetch(`${API}${path}`, {
    ...options,
    headers
  });

  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.detail || data.message || `Request failed (${response.status})`);
  }
  return data;
}

function ShieldCore() {
  return (
    <Float speed={2} rotationIntensity={0.35} floatIntensity={0.65}>
      <group>
        <mesh>
          <icosahedronGeometry args={[1.25, 1]} />
          <meshStandardMaterial
            color="#102d68"
            metalness={0.8}
            roughness={0.18}
            wireframe
            emissive="#176bff"
            emissiveIntensity={1.4}
          />
        </mesh>
        <mesh scale={0.78}>
          <icosahedronGeometry args={[1.25, 1]} />
          <MeshDistortMaterial
            color="#168cff"
            emissive="#075dff"
            emissiveIntensity={1.6}
            roughness={0.12}
            metalness={0.8}
            distort={0.18}
            speed={2}
            transparent
            opacity={0.48}
          />
        </mesh>
        <mesh rotation={[0, 0, Math.PI / 4]} scale={1.45}>
          <torusGeometry args={[1, 0.008, 8, 120]} />
          <meshBasicMaterial color="#43d9ff" />
        </mesh>
      </group>
    </Float>
  );
}

function SecurityVisual() {
  return (
    <div className="hero-visual">
      <div className="hero-orbit orbit-one" />
      <div className="hero-orbit orbit-two" />
      <div className="hero-glow" />
      <Canvas camera={{ position: [0, 0, 4.5], fov: 42 }}>
        <ambientLight intensity={1.1} />
        <pointLight position={[3, 3, 4]} intensity={2.8} color="#31baff" />
        <pointLight position={[-3, -2, 2]} intensity={2} color="#754bff" />
        <Stars radius={30} depth={20} count={650} factor={3} fade speed={1} />
        <ShieldCore />
        <OrbitControls enableZoom={false} enablePan={false} autoRotate autoRotateSpeed={1.1} />
      </Canvas>
      <div className="visual-tag"><span className="live-dot" /> AI DEFENSE ACTIVE</div>
    </div>
  );
}

function StatCard({ icon: Icon, label, value, change, tone = "blue", sub }) {
  return (
    <motion.div
      className={`stat-card stat-${tone}`}
      whileHover={{ y: -5, scale: 1.015 }}
      transition={{ duration: 0.2 }}
    >
      <div className="stat-top">
        <div className="stat-icon"><Icon size={19} /></div>
        <span className="stat-change">{change}</span>
      </div>
      <div className="stat-value">{value}</div>
      <div className="stat-label">{label}</div>
      {sub && <div className="stat-sub">{sub}</div>}
    </motion.div>
  );
}

function SectionTitle({ eyebrow, title, description, action }) {
  return (
    <div className="section-title">
      <div>
        <div className="eyebrow">{eyebrow}</div>
        <h1>{title}</h1>
        {description && <p>{description}</p>}
      </div>
      {action}
    </div>
  );
}

function StatusPill({ status }) {
  const value = String(status || "UNKNOWN").toUpperCase();
  const cls = value.includes("ALLOW") ? "safe" :
    value.includes("BLOCK") ? "danger" :
    value.includes("REVIEW") ? "warning" : "neutral";

  return <span className={`status-pill ${cls}`}>{value}</span>;
}

function EmptyState({ icon: Icon = FileText, title, message }) {
  return (
    <div className="empty-state">
      <div className="empty-icon"><Icon size={25} /></div>
      <h3>{title}</h3>
      <p>{message}</p>
    </div>
  );
}

export default function App() {
  const [token, setToken] = useState(() => localStorage.getItem("pf_token") || "");
  const [user, setUser] = useState(null);
  const [page, setPage] = useState("overview");
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [loading, setLoading] = useState(true);
  const [authMode, setAuthMode] = useState(() =>
    new URLSearchParams(window.location.search).has("reset_token") ? "reset" : "login"
  );
  const [authName, setAuthName] = useState("");
  const [authEmail, setAuthEmail] = useState("");
  const [authPassword, setAuthPassword] = useState("");
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState("");
  const [authMessage, setAuthMessage] = useState("");
  const [resetToken, setResetToken] = useState(() =>
    new URLSearchParams(window.location.search).get("reset_token") || ""
  );
  const [resetPassword, setResetPassword] = useState("");
  const [confirmResetPassword, setConfirmResetPassword] = useState("");
  const [error, setError] = useState("");
  const [stats, setStats] = useState({ total: 0, allowed: 0, reviewed: 0, blocked: 0 });
  const [history, setHistory] = useState([]);
  const [prompt, setPrompt] = useState("");
  const [scanLoading, setScanLoading] = useState(false);
  const [scanResult, setScanResult] = useState(null);
  const [file, setFile] = useState(null);
  const [fileLoading, setFileLoading] = useState(false);
  const [adminUsers, setAdminUsers] = useState([]);
  const [adminStats, setAdminStats] = useState(null);
  const [searchTerm, setSearchTerm] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [notifications, setNotifications] = useState(true);

  const navItems = [
    { id: "overview", label: "Overview", icon: LayoutDashboard, group: "WORKSPACE" },
    { id: "scanner", label: "AI Scanner", icon: ScanLine, group: "WORKSPACE" },
    { id: "history", label: "Scan History", icon: History, group: "WORKSPACE" },
    { id: "threats", label: "Threat Intelligence", icon: Radar, group: "SECURITY" },
    { id: "admin", label: "Admin Center", icon: Users, group: "MANAGEMENT" },
    { id: "settings", label: "Settings", icon: Settings, group: "MANAGEMENT" }
  ];

  const loadDashboard = async (authToken = token) => {
    if (!authToken) return;
    const results = await Promise.allSettled([
      api("/stats", {}, authToken),
      api("/history", {}, authToken),
      api("/me", {}, authToken)
    ]);

    if (results[0].status === "fulfilled") {
      const d = results[0].value;
      setStats({
        total: d.total ?? d.total_scans ?? 0,
        allowed: d.allowed ?? d.allowed_scans ?? 0,
        reviewed: d.reviewed ?? d.review ?? 0,
        blocked: d.blocked ?? d.blocked_scans ?? 0
      });
    }
    if (results[1].status === "fulfilled") {
      const d = results[1].value;
      setHistory(Array.isArray(d) ? d : d.history || d.items || d.scans || []);
    }
    if (results[2].status === "fulfilled") {
      const d = results[2].value;
      setUser(d.user || d);
    }
  };

  const startSession = async () => {
    setAuthBusy(true);
    setAuthError("");
    setAuthMessage("");
    try {
      const session = await api("/guest-session", { method: "POST" });
      const activeToken = session.access_token || session.token;
      if (!activeToken) throw new Error("Guest session token was not returned.");
      localStorage.setItem("pf_token", activeToken);
      setToken(activeToken);
      await loadDashboard(activeToken);
    } catch (e) {
      setAuthError(e.message || "Unable to start guest session.");
    } finally {
      setAuthBusy(false);
      setLoading(false);
    }
  };

  const handleAuthSubmit = async (event) => {
    event.preventDefault();
    setAuthBusy(true);
    setAuthError("");
    setAuthMessage("");

    try {
      if (authMode === "register") {
        await api("/register", {
          method: "POST",
          body: JSON.stringify({
            name: authName.trim(),
            email: authEmail.trim(),
            password: authPassword
          })
        });
      }

      const result = await api("/login", {
        method: "POST",
        body: JSON.stringify({
          email: authEmail.trim(),
          password: authPassword
        })
      });

      const activeToken = result.access_token;
      if (!activeToken) throw new Error("Login token was not returned.");

      localStorage.setItem("pf_token", activeToken);
      setToken(activeToken);
      setUser(result.user || null);
      await loadDashboard(activeToken);
      setAuthPassword("");
    } catch (e) {
      setAuthError(e.message || "Authentication failed. Please try again.");
    } finally {
      setAuthBusy(false);
      setLoading(false);
    }
  };

  const handleForgotPassword = async (event) => {
    event.preventDefault();
    setAuthBusy(true);
    setAuthError("");
    setAuthMessage("");

    try {
      const result = await api("/forgot-password", {
        method: "POST",
        body: JSON.stringify({ email: authEmail.trim() })
      });
      setAuthMessage(result.message || "If an account exists for that email, a reset link has been sent.");
    } catch (e) {
      setAuthError(e.message || "Unable to process your request. Please try again.");
    } finally {
      setAuthBusy(false);
    }
  };

  const handleResetPassword = async (event) => {
    event.preventDefault();
    setAuthBusy(true);
    setAuthError("");
    setAuthMessage("");

    if (resetPassword !== confirmResetPassword) {
      setAuthError("Passwords do not match.");
      setAuthBusy(false);
      return;
    }

    try {
      const result = await api("/reset-password", {
        method: "POST",
        body: JSON.stringify({
          token: resetToken,
          new_password: resetPassword
        })
      });

      setAuthMessage(result.message || "Password reset successfully. Please sign in.");
      setAuthMode("login");
      setResetPassword("");
      setConfirmResetPassword("");
      setResetToken("");
      window.history.replaceState({}, document.title, window.location.pathname);
    } catch (e) {
      setAuthError(e.message || "Unable to reset password. The link may have expired.");
    } finally {
      setAuthBusy(false);
    }
  };


  useEffect(() => {
    const initialize = async () => {
      if (!token) {
        setLoading(false);
        return;
      }

      try {
        await api("/me", {}, token);
        await loadDashboard(token);
      } catch {
        localStorage.removeItem("pf_token");
        setToken("");
        setUser(null);
      } finally {
        setLoading(false);
      }
    };

    initialize();
    // Validate an existing session only once on startup.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const refreshAll = async () => {
    setRefreshing(true);
    try {
      await loadDashboard();
      setError("");
    } catch (e) {
      setError(e.message);
    } finally {
      setRefreshing(false);
    }
  };

  const runPromptScan = async () => {
    if (!prompt.trim()) return;
    setScanLoading(true);
    setScanResult(null);
    setError("");
    try {
      const result = await api("/scan", {
        method: "POST",
        body: JSON.stringify({ prompt: prompt.trim() })
      }, token);
      setScanResult(result);
      await loadDashboard();
    } catch (e) {
      setError(e.message);
    } finally {
      setScanLoading(false);
    }
  };

  const runFileScan = async () => {
    if (!file) return;
    setFileLoading(true);
    setScanResult(null);
    setError("");
    try {
      const form = new FormData();
      form.append("file", file);
      const result = await api("/scan-file", { method: "POST", body: form }, token);
      setScanResult(result);
      await loadDashboard();
    } catch (e) {
      setError(e.message);
    } finally {
      setFileLoading(false);
    }
  };

  const loadAdmin = async () => {
    try {
      const [users, summary] = await Promise.all([
        api("/admin/users", {}, token),
        api("/admin/stats", {}, token)
      ]);
      setAdminUsers(Array.isArray(users) ? users : users.users || []);
      setAdminStats(summary);
    } catch (e) {
      setError(e.message);
    }
  };

  const toggleUser = async (id, active) => {
    try {
      await api(`/admin/users/${id}/status`, {
        method: "PATCH",
        body: JSON.stringify({ is_active: !active })
      }, token);
      await loadAdmin();
    } catch (e) {
      setError(e.message);
    }
  };

  useEffect(() => {
    if (page === "admin" && token) loadAdmin();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [page, token]);

  const chartData = useMemo(() => {
    const now = new Date();
    return Array.from({ length: 7 }, (_, i) => {
      const d = new Date(now);
      d.setDate(now.getDate() - (6 - i));
      const day = d.toLocaleDateString("en", { weekday: "short" });
      const dayItems = history.filter(item => {
        const stamp = item.created_at || item.timestamp || item.date;
        return stamp && new Date(stamp).toDateString() === d.toDateString();
      });
      return {
        day,
        scans: dayItems.length,
        threats: dayItems.filter(x => String(x.decision || "").toUpperCase() !== "ALLOW").length
      };
    });
  }, [history]);

  const threatRatio = stats.total
    ? Math.round(((stats.blocked + stats.reviewed) / stats.total) * 100)
    : 0;

  const filteredHistory = history.filter(item => {
    const text = `${item.filename || ""} ${item.prompt || ""} ${item.decision || ""}`.toLowerCase();
    return text.includes(searchTerm.toLowerCase());
  });

  const changePage = (id) => {
    setPage(id);
    setSidebarOpen(false);
    setError("");
  };

  const signOut = () => {
    localStorage.removeItem("pf_token");
    setToken("");
    setUser(null);
    setHistory([]);
    setStats({ total: 0, allowed: 0, reviewed: 0, blocked: 0 });
    setScanResult(null);
    setPrompt("");
    setAuthMode("login");
    setAuthPassword("");
    setAuthError("");
    setAuthMessage("");
    setLoading(false);
  };

  if (loading) {
    return (
      <div className="boot-screen">
        <div className="boot-logo"><Shield size={34} /></div>
        <div className="boot-spinner" />
        <h2>PROMPT<span>FIREWALL</span></h2>
        <p>Initializing AI defense systems...</p>
        <div className="boot-progress"><span /></div>
      </div>
    );
  }

  if (!token) {
    return (
      <div className="auth-screen">
        <div className="auth-glow auth-glow-one" />
        <div className="auth-glow auth-glow-two" />
        <motion.div
          className="auth-card"
          initial={{ opacity: 0, y: 22, scale: 0.98 }}
          animate={{ opacity: 1, y: 0, scale: 1 }}
          transition={{ duration: 0.45 }}
        >
          <div className="auth-brand">
            <div className="auth-brand-icon"><Shield size={27} /></div>
            <div>
              <strong>PROMPT<span>FIREWALL</span></strong>
              <small>AI SECURITY PLATFORM</small>
            </div>
          </div>

          <div className="auth-heading">
            <span className="auth-eyebrow"><span /> SECURE ACCESS PORTAL</span>
            <h1>
              {authMode === "login" ? "Welcome back" :
                authMode === "register" ? "Create your account" :
                  authMode === "forgot" ? "Forgot password?" : "Set new password"}
            </h1>
            <p>
              {authMode === "login" ? "Sign in to access your AI security workspace." :
                authMode === "register" ? "Create an account to protect and monitor your AI environment." :
                  authMode === "forgot" ? "Enter your email and we'll send you a secure reset link." :
                    "Choose a strong new password for your account."}
            </p>
          </div>

          {authMode !== "forgot" && authMode !== "reset" && (
            <div className="auth-tabs">
              <button type="button" className={authMode === "login" ? "active" : ""}
                onClick={() => { setAuthMode("login"); setAuthError(""); setAuthMessage(""); }}>
                Sign in
              </button>
              <button type="button" className={authMode === "register" ? "active" : ""}
                onClick={() => { setAuthMode("register"); setAuthError(""); setAuthMessage(""); }}>
                Create account
              </button>
            </div>
          )}

          <form
            className="auth-form"
            onSubmit={
              authMode === "forgot" ? handleForgotPassword :
                authMode === "reset" ? handleResetPassword : handleAuthSubmit
            }
          >
            {(authMode === "login" || authMode === "register" || authMode === "forgot") && (
              <>
                {authMode === "register" && (
                  <label>
                    <span>FULL NAME</span>
                    <input value={authName} onChange={e => setAuthName(e.target.value)}
                      placeholder="Enter your name" autoComplete="name" minLength={2} maxLength={80} required />
                  </label>
                )}

                <label>
                  <span>EMAIL ADDRESS</span>
                  <input type="email" value={authEmail}
                    onChange={e => setAuthEmail(e.target.value)}
                    placeholder="you@example.com" autoComplete="email" required />
                </label>
              </>
            )}

            {(authMode === "login" || authMode === "register") && (
              <label>
                <span>PASSWORD</span>
                <input type="password" value={authPassword}
                  onChange={e => setAuthPassword(e.target.value)}
                  placeholder={authMode === "register" ? "At least 10 characters" : "Enter your password"}
                  autoComplete={authMode === "login" ? "current-password" : "new-password"}
                  minLength={authMode === "register" ? 10 : 1} maxLength={128} required />
              </label>
            )}

            {authMode === "reset" && (
              <>
                <label>
                  <span>NEW PASSWORD</span>
                  <input type="password" value={resetPassword}
                    onChange={e => setResetPassword(e.target.value)}
                    placeholder="At least 10 characters"
                    autoComplete="new-password" minLength={10} maxLength={128} required />
                </label>
                <label>
                  <span>CONFIRM NEW PASSWORD</span>
                  <input type="password" value={confirmResetPassword}
                    onChange={e => setConfirmResetPassword(e.target.value)}
                    placeholder="Re-enter your new password"
                    autoComplete="new-password" minLength={10} maxLength={128} required />
                </label>
                <p className="auth-hint">Use at least 10 characters, including uppercase, lowercase and a number.</p>
              </>
            )}

            {authMode === "register" && (
              <p className="auth-hint">Use at least 10 characters, including uppercase, lowercase and a number.</p>
            )}

            {authError && <div className="auth-alert"><ShieldAlert size={16} /> {authError}</div>}
            {authMessage && <div className="auth-success"><CheckCircle2 size={16} /> {authMessage}</div>}

            <button className="auth-submit" type="submit" disabled={authBusy}>
              {authBusy ? <><RefreshCw size={17} className="spin" /> Please wait...</> :
                <>{authMode === "login" ? "Sign in securely" :
                  authMode === "register" ? "Create account" :
                    authMode === "forgot" ? "Send reset link" : "Reset password"}
                  <ArrowUpRight size={17} /></>}
            </button>
          </form>

          {authMode === "login" && (
            <button className="auth-back-link" type="button"
              onClick={() => {
                setAuthMode("forgot");
                setAuthError("");
                setAuthMessage("");
              }}>
              Forgot Password?
            </button>
          )}

          {(authMode === "forgot" || authMode === "reset") && (
            <button className="auth-back-link" type="button"
              onClick={() => {
                setAuthMode("login");
                setAuthError("");
                setAuthMessage("");
              }}>
              Back to Sign in
            </button>
          )}

          {(authMode === "login" || authMode === "register") && (
            <>
              <div className="auth-separator"><span /> OR <span /></div>
              <button className="auth-guest" type="button" onClick={startSession} disabled={authBusy}>
                <Users size={17} /> Continue as Guest
              </button>
            </>
          )}
          <p className="auth-footer"><LockKeyhole size={13} /> Protected access ? PromptFirewall AI Security</p>
        </motion.div>
        <div className="auth-version">PROMPTFIREWALL ? VERSION 3.2</div>
      </div>
    );
  }

  return (
    <div className="app-shell">
      <div className="ambient ambient-a" />
      <div className="ambient ambient-b" />

      {sidebarOpen && <div className="mobile-overlay" onClick={() => setSidebarOpen(false)} />}

      <aside className={`sidebar ${sidebarOpen ? "sidebar-open" : ""}`}>
        <div className="brand">
          <div className="brand-mark"><Shield size={23} strokeWidth={2.3} /></div>
          <div className="brand-copy">
            <strong>PROMPT<span>FIREWALL</span></strong>
            <small>AI SECURITY PLATFORM</small>
          </div>
          <button className="mobile-close" onClick={() => setSidebarOpen(false)}><X /></button>
        </div>

        <div className="workspace-chip">
          <div className="workspace-avatar">P</div>
          <div><strong>Personal Workspace</strong><small>Local environment</small></div>
          <ChevronDown size={15} />
        </div>

        <nav className="side-nav">
          {["WORKSPACE", "SECURITY", "MANAGEMENT"].map(group => (
            <div className="nav-group" key={group}>
              <div className="nav-caption">{group}</div>
              {navItems.filter(item => item.group === group).map(item => {
                const Icon = item.icon;
                return (
                  <button
                    key={item.id}
                    className={`nav-link ${page === item.id ? "active" : ""}`}
                    onClick={() => changePage(item.id)}
                  >
                    <Icon size={18} />
                    <span>{item.label}</span>
                    {item.id === "threats" && <i className="nav-indicator" />}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="plan-card">
            <div className="plan-icon"><Zap size={16} /></div>
            <div><strong>AI Defense Engine</strong><small>Protection is active</small></div>
            <span className="live-dot" />
          </div>
          <div className="profile-row">
            <div className="profile-avatar">{(user?.username || user?.email || "G").charAt(0).toUpperCase()}</div>
            <div className="profile-info">
              <strong>{user?.username || user?.email || "Guest User"}</strong>
              <small>{user?.role || "USER"} ACCOUNT</small>
            </div>
            <button className="icon-btn small" title="Sign out" onClick={signOut}><LogOut size={16} /></button>
          </div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <button className="icon-btn menu-toggle" onClick={() => setSidebarOpen(true)}><Menu size={20} /></button>
            <div className="breadcrumb">Workspace <ChevronRight size={14} /> <strong>{navItems.find(x => x.id === page)?.label}</strong></div>
          </div>
          <div className="topbar-right">
            <div className="system-status"><span className="live-dot" /> ALL SYSTEMS NORMAL</div>
            <button className="icon-btn" onClick={refreshAll} title="Refresh"><RefreshCw size={17} className={refreshing ? "spin" : ""} /></button>
            <button className="icon-btn notification-btn" onClick={() => setNotifications(!notifications)} title="Notifications"><Bell size={17} />{notifications && <i />}</button>
            <div className="top-avatar">{(user?.username || "G").charAt(0).toUpperCase()}</div>
          </div>
        </header>

        {error && (
          <div className="inline-alert">
            <AlertTriangle size={16} /> {error}
            <button onClick={() => setError("")}><X size={15} /></button>
          </div>
        )}

        <div className="page-content">
          <AnimatePresence mode="wait">
            {page === "overview" && (
              <motion.div key="overview" className="page-view" initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -8 }}>
                <SectionTitle
                  eyebrow="SECURITY COMMAND CENTER"
                  title={<>Your AI environment, <span className="gradient-text">under control.</span></>}
                  description="Monitor, analyze and protect your AI interactions from one intelligent workspace."
                  action={<button className="outline-btn" onClick={refreshAll}><RefreshCw size={15} /> Refresh data</button>}
                />

                <div className="hero-panel">
                  <div className="hero-copy">
                    <div className="hero-kicker"><span className="live-dot" /> REAL-TIME PROTECTION</div>
                    <h2>Intelligence that<br /><span>stops threats.</span></h2>
                    <p>Advanced AI-powered prompt inspection is monitoring your environment and analyzing suspicious behavior.</p>
                    <button className="hero-btn" onClick={() => changePage("scanner")}>Launch AI scanner <ArrowUpRight size={17} /></button>
                    <div className="hero-foot"><LockKeyhole size={14} /> Your security engine is online</div>
                  </div>
                  <SecurityVisual />
                  <div className="hero-corner">PF / 3.2</div>
                </div>

                <div className="stats-grid">
                  <StatCard icon={Activity} label="Total Scans" value={stats.total.toLocaleString()} change="ALL TIME" tone="blue" sub="Analyzed requests" />
                  <StatCard icon={ShieldCheck} label="Allowed Requests" value={stats.allowed.toLocaleString()} change="SAFE" tone="green" sub="Passed security checks" />
                  <StatCard icon={AlertTriangle} label="Needs Review" value={stats.reviewed.toLocaleString()} change="REVIEW" tone="orange" sub="Flagged for inspection" />
                  <StatCard icon={ShieldX} label="Blocked Threats" value={stats.blocked.toLocaleString()} change="BLOCKED" tone="red" sub="Threats prevented" />
                </div>

                <div className="dashboard-grid">
                  <section className="panel chart-panel">
                    <div className="panel-heading">
                      <div><span className="eyebrow">ACTIVITY OVERVIEW</span><h3>Security analytics</h3></div>
                      <span className="panel-period">LAST 7 DAYS</span>
                    </div>
                    <div className="chart-legend"><span><i className="legend-blue" /> Scans</span><span><i className="legend-violet" /> Threats</span></div>
                    <div className="chart-wrap">
                      <ResponsiveContainer width="100%" height="100%">
                        <AreaChart data={chartData}>
                          <defs>
                            <linearGradient id="scanGradient" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#27a9ff" stopOpacity={0.35} /><stop offset="95%" stopColor="#27a9ff" stopOpacity={0} /></linearGradient>
                            <linearGradient id="threatGradient" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#9b73ff" stopOpacity={0.25} /><stop offset="95%" stopColor="#9b73ff" stopOpacity={0} /></linearGradient>
                          </defs>
                          <CartesianGrid stroke="#ffffff0b" vertical={false} />
                          <XAxis dataKey="day" stroke="#68758d" tickLine={false} axisLine={false} />
                          <YAxis stroke="#68758d" tickLine={false} axisLine={false} />
                          <Tooltip contentStyle={{ background: "#101a2c", border: "1px solid #263a5b", borderRadius: 12, color: "#fff" }} />
                          <Area type="monotone" dataKey="scans" stroke="#35b7ff" strokeWidth={2.5} fill="url(#scanGradient)" />
                          <Area type="monotone" dataKey="threats" stroke="#9b73ff" strokeWidth={2} fill="url(#threatGradient)" />
                        </AreaChart>
                      </ResponsiveContainer>
                    </div>
                    {history.length === 0 && <div className="chart-empty-note">Your scan activity will appear here after your first scan.</div>}
                  </section>

                  <section className="panel posture-panel">
                    <div className="panel-heading"><div><span className="eyebrow">DEFENSE OVERVIEW</span><h3>Threat exposure</h3></div><Shield size={18} className="muted-icon" /></div>
                    <div className="posture-visual">
                      <div className="posture-ring">
                        <div><strong>{threatRatio}%</strong><small>FLAGGED</small></div>
                      </div>
                    </div>
                    <div className="posture-caption"><span className="live-dot" /> Protection engine active</div>
                    <div className="posture-details">
                      <div><span><i className="legend-blue" /> Safe traffic</span><strong>{stats.allowed}</strong></div>
                      <div><span><i className="legend-violet" /> Flagged traffic</span><strong>{stats.reviewed + stats.blocked}</strong></div>
                    </div>
                  </section>
                </div>

                <section className="panel recent-panel">
                  <div className="panel-heading">
                    <div><span className="eyebrow">LATEST ACTIVITY</span><h3>Recent security scans</h3></div>
                    <button className="text-btn" onClick={() => changePage("history")}>View all <ArrowUpRight size={15} /></button>
                  </div>
                  {history.length ? (
                    <div className="table-scroll"><table className="data-table">
                      <thead><tr><th>REQUEST</th><th>TYPE</th><th>RISK SCORE</th><th>DECISION</th><th>TIME</th></tr></thead>
                      <tbody>{history.slice(0, 5).map((item, i) => (
                        <tr key={item.id || i}>
                          <td className="request-cell"><span className="table-icon"><FileText size={15} /></span>{(item.filename || item.prompt || "Prompt scan").slice(0, 38)}</td>
                          <td>{item.file_type || "TEXT"}</td>
                          <td>{Number(item.risk_score || 0).toFixed(1)}%</td>
                          <td><StatusPill status={item.decision} /></td>
                          <td>{item.created_at ? new Date(item.created_at).toLocaleString() : "Recent"}</td>
                        </tr>
                      ))}</tbody>
                    </table></div>
                  ) : <EmptyState title="No scan activity yet" message="Launch the AI scanner to inspect your first prompt." />}
                </section>
              </motion.div>
            )}

            {page === "scanner" && (
              <motion.div key="scanner" className="page-view" initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -8 }}>
                <SectionTitle eyebrow="AI SECURITY ENGINE" title={<>Intelligent <span className="gradient-text">prompt scanner.</span></>} description="Inspect prompts and files for injection attacks, policy violations and suspicious instructions." />
                <div className="scanner-layout">
                  <section className="panel scanner-panel">
                    <div className="scanner-tabs"><span className="scanner-tab active"><Terminal size={16} /> Prompt analysis</span><span className="scanner-secure"><LockKeyhole size={13} /> PRIVATE SESSION</span></div>
                    <label className="field-label">PROMPT INPUT</label>
                    <textarea className="prompt-input" value={prompt} onChange={e => setPrompt(e.target.value)} placeholder="Paste your AI prompt here...&#10;&#10;Example: Summarize this document and identify the key points." />
                    <div className="input-footer"><span>{prompt.length} characters</span><button className="clear-btn" onClick={() => { setPrompt(""); setScanResult(null); }}><Trash2 size={13} /> Clear input</button></div>
                    <button className="primary-btn scan-submit" disabled={scanLoading || !prompt.trim()} onClick={runPromptScan}>
                      {scanLoading ? <><RefreshCw size={17} className="spin" /> Analyzing prompt...</> : <><ScanLine size={17} /> Analyze prompt <ArrowUpRight size={16} /></>}
                    </button>
                    <div className="scanner-divider"><span /> OR SCAN A FILE <span /></div>
                    <label className="upload-zone">
                      <input type="file" accept=".pdf,.txt,.docx,.png,.jpg,.jpeg" onChange={e => setFile(e.target.files?.[0] || null)} />
                      <div className="upload-icon"><UploadCloud size={25} /></div>
                      <strong>{file ? file.name : "Drop your file here or browse"}</strong>
                      <span>{file ? `${(file.size / 1024).toFixed(1)} KB Â· Ready to analyze` : "PDF, TXT, DOCX, PNG, JPG Â· Select a file to scan"}</span>
                    </label>
                    <button className="secondary-btn file-submit" disabled={!file || fileLoading} onClick={runFileScan}>
                      {fileLoading ? <><RefreshCw size={16} className="spin" /> Scanning file...</> : <><FileText size={16} /> Scan uploaded file</>}
                    </button>
                  </section>

                  <section className="panel result-panel">
                    <div className="panel-heading"><div><span className="eyebrow">ANALYSIS OUTPUT</span><h3>Security assessment</h3></div><div className="result-pulse"><span /></div></div>
                    {scanResult ? (
                      <div className="result-content">
                        <div className={`result-status ${String(scanResult.decision).toUpperCase() === "ALLOW" ? "result-safe" : String(scanResult.decision).toUpperCase() === "BLOCK" ? "result-danger" : "result-warning"}`}>
                          {String(scanResult.decision).toUpperCase() === "ALLOW" ? <ShieldCheck size={30} /> : <ShieldAlert size={30} />}
                          <div><small>FINAL DECISION</small><strong>{scanResult.decision || "ANALYZED"}</strong></div>
                        </div>
                        <div className="risk-meter">
                          <div className="risk-heading"><span>Risk score</span><strong>{Number(scanResult.risk_score || 0).toFixed(1)}<small>/100</small></strong></div>
                          <div className="risk-track"><span style={{ width: `${Math.min(100, Math.max(0, Number(scanResult.risk_score || 0)))}%` }} /></div>
                          <div className="risk-scale"><span>LOW RISK</span><span>HIGH RISK</span></div>
                        </div>
                        <div className="result-metrics">
                          <div><small>Threats found</small><strong>{scanResult.threat_count ?? 0}</strong></div>
                          <div><small>ML prediction</small><strong>{scanResult.ml_prediction ?? "â€”"}</strong></div>
                        </div>
                        {scanResult.explanation && <div className="result-explanation"><strong>Analysis summary</strong><p>{scanResult.explanation}</p></div>}
                        {scanResult.threats?.length > 0 && <div className="threat-list"><strong>Detected threats</strong>{scanResult.threats.map((t, i) => <div key={i}><AlertTriangle size={14} /> {typeof t === "string" ? t : t.type || t.name || JSON.stringify(t)}</div>)}</div>}
                        <button className="secondary-btn full-btn" onClick={() => { setScanResult(null); setPrompt(""); setFile(null); }}>Start new analysis <ChevronRight size={16} /></button>
                      </div>
                    ) : (
                      <EmptyState icon={Fingerprint} title="Awaiting analysis" message="Submit a prompt or upload a file. Your AI security assessment will appear here." />
                    )}
                  </section>
                </div>
                <div className="scanner-feature-row">
                  <div><ShieldCheck size={18} /><span><strong>Injection detection</strong><small>Identify malicious instructions</small></span></div>
                  <div><Cpu size={18} /><span><strong>ML risk analysis</strong><small>Intelligent threat classification</small></span></div>
                  <div><LockKeyhole size={18} /><span><strong>Secure inspection</strong><small>Protected API communication</small></span></div>
                </div>
              </motion.div>
            )}

            {page === "history" && (
              <motion.div key="history" className="page-view" initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -8 }}>
                <SectionTitle eyebrow="AUDIT & ACTIVITY LOG" title={<>Scan <span className="gradient-text">history.</span></>} description="Review previous prompt inspections and file analysis results." action={<button className="outline-btn" onClick={refreshAll}><RefreshCw size={15} /> Refresh</button>} />
                <section className="panel history-panel">
                  <div className="history-toolbar">
                    <div className="search-box"><Search size={17} /><input value={searchTerm} onChange={e => setSearchTerm(e.target.value)} placeholder="Search scans, files or decisions..." /></div>
                    <span className="record-count">{filteredHistory.length} RECORDS</span>
                  </div>
                  {filteredHistory.length ? (
                    <div className="table-scroll"><table className="data-table history-table">
                      <thead><tr><th>REQUEST / FILE</th><th>TYPE</th><th>RISK SCORE</th><th>THREATS</th><th>DECISION</th><th>DATE</th></tr></thead>
                      <tbody>{filteredHistory.map((item, i) => (
                        <tr key={item.id || i}>
                          <td className="request-cell"><span className="table-icon"><FileText size={15} /></span><span>{(item.filename || item.prompt || "Prompt scan").slice(0, 45)}</span></td>
                          <td>{item.file_type || "TEXT"}</td>
                          <td>{Number(item.risk_score || 0).toFixed(1)}%</td>
                          <td>{item.threat_count ?? 0}</td>
                          <td><StatusPill status={item.decision} /></td>
                          <td>{item.created_at ? new Date(item.created_at).toLocaleString() : "â€”"}</td>
                        </tr>
                      ))}</tbody>
                    </table></div>
                  ) : <EmptyState title="No matching records" message="Your scan history will appear here after you run an analysis." />}
                </section>
              </motion.div>
            )}

            {page === "threats" && (
              <motion.div key="threats" className="page-view" initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -8 }}>
                <SectionTitle eyebrow="THREAT INTELLIGENCE" title={<>Understand the <span className="gradient-text">attack surface.</span></>} description="Explore common prompt security risks and monitor the findings from your scans." />
                <div className="threat-summary-grid">
                  <StatCard icon={Radar} label="Flagged activity" value={stats.reviewed + stats.blocked} change="DETECTED" tone="orange" />
                  <StatCard icon={ShieldCheck} label="Safe interactions" value={stats.allowed} change="CLEARED" tone="green" />
                  <StatCard icon={Gauge} label="Threat exposure" value={`${threatRatio}%`} change="CURRENT" tone="violet" />
                </div>
                <div className="threat-cards">
                  {[
                    { icon: Terminal, name: "Prompt Injection", tag: "HIGH RISK", desc: "Attempts to override system instructions or manipulate the model into ignoring its intended behavior.", color: "red" },
                    { icon: Fingerprint, name: "Instruction Override", tag: "HIGH RISK", desc: "Malicious instructions designed to supersede trusted prompts and safety boundaries.", color: "orange" },
                    { icon: Database, name: "Sensitive Data Exposure", tag: "CRITICAL", desc: "Attempts to reveal confidential information, hidden prompts or protected data.", color: "violet" },
                    { icon: Globe, name: "Jailbreak Attempts", tag: "ELEVATED", desc: "Requests that try to bypass safeguards through role-play or adversarial phrasing.", color: "blue" }
                  ].map((t, i) => {
                    const Icon = t.icon;
                    return <motion.div className="panel threat-card" key={t.name} whileHover={{ y: -4 }}>
                      <div className={`threat-icon ${t.color}`}><Icon size={21} /></div>
                      <div className="threat-card-top"><span className={`threat-tag ${t.color}`}>{t.tag}</span><span className="threat-number">0{i + 1}</span></div>
                      <h3>{t.name}</h3><p>{t.desc}</p>
                    </motion.div>;
                  })}
                </div>
                <section className="panel recent-panel">
                  <div className="panel-heading"><div><span className="eyebrow">YOUR ENVIRONMENT</span><h3>Latest detected activity</h3></div></div>
                  {history.filter(x => String(x.decision || "").toUpperCase() !== "ALLOW").length ? (
                    <div className="table-scroll"><table className="data-table">
                      <thead><tr><th>REQUEST</th><th>RISK</th><th>DECISION</th><th>DATE</th></tr></thead>
                      <tbody>{history.filter(x => String(x.decision || "").toUpperCase() !== "ALLOW").slice(0, 8).map((x, i) => <tr key={x.id || i}><td>{(x.filename || x.prompt || "Security event").slice(0, 42)}</td><td>{Number(x.risk_score || 0).toFixed(1)}%</td><td><StatusPill status={x.decision} /></td><td>{x.created_at ? new Date(x.created_at).toLocaleString() : "â€”"}</td></tr>)}</tbody>
                    </table></div>
                  ) : <EmptyState icon={ShieldCheck} title="No flagged activity" message="No flagged scans are currently recorded in this session." />}
                </section>
              </motion.div>
            )}

            {page === "admin" && (
              <motion.div key="admin" className="page-view" initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -8 }}>
                <SectionTitle eyebrow="PLATFORM MANAGEMENT" title={<>Admin <span className="gradient-text">center.</span></>} description="Manage platform accounts and inspect administrative statistics." action={<button className="outline-btn" onClick={loadAdmin}><RefreshCw size={15} /> Refresh</button>} />
                <div className="stats-grid">
                  <StatCard icon={Users} label="Registered users" value={adminStats?.total_users ?? adminUsers.length} change="ACCOUNTS" tone="blue" />
                  <StatCard icon={Activity} label="Platform scans" value={adminStats?.total_scans ?? stats.total} change="ACTIVITY" tone="green" />
                  <StatCard icon={ShieldAlert} label="Flagged scans" value={adminStats?.blocked ?? stats.blocked} change="SECURITY" tone="orange" />
                  <StatCard icon={Server} label="System status" value="ONLINE" change="API" tone="violet" />
                </div>
                <section className="panel history-panel">
                  <div className="panel-heading"><div><span className="eyebrow">USER DIRECTORY</span><h3>Registered accounts</h3></div><span className="record-count">{adminUsers.length} USERS</span></div>
                  {adminUsers.length ? <div className="table-scroll"><table className="data-table">
                    <thead><tr><th>USER</th><th>EMAIL</th><th>ROLE</th><th>STATUS</th><th>ACTION</th></tr></thead>
                    <tbody>{adminUsers.map((u, i) => <tr key={u.id || i}>
                      <td>{u.username || u.name || `User ${u.id}`}</td><td>{u.email || "â€”"}</td><td>{u.role || "user"}</td>
                      <td><StatusPill status={u.is_active === false ? "BLOCKED" : "ACTIVE"} /></td>
                      <td><button className="small-action" onClick={() => toggleUser(u.id, u.is_active !== false)}>{u.is_active === false ? "Activate" : "Deactivate"}</button></td>
                    </tr>)}</tbody>
                  </table></div> : <EmptyState icon={Users} title="Admin data unavailable" message="This section requires an account with administrator permissions." />}
                </section>
              </motion.div>
            )}

            {page === "settings" && (
              <motion.div key="settings" className="page-view" initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -8 }}>
                <SectionTitle eyebrow="PREFERENCES & CONFIGURATION" title={<>Workspace <span className="gradient-text">settings.</span></>} description="Review your local environment and workspace preferences." />
                <div className="settings-grid">
                  <section className="panel settings-panel">
                    <div className="panel-heading"><div><span className="eyebrow">GENERAL</span><h3>Workspace preferences</h3></div><Settings size={19} className="muted-icon" /></div>
                    <div className="setting-row"><div className="setting-symbol"><Bell size={18} /></div><div className="setting-copy"><strong>In-app notifications</strong><small>Show security and workspace notifications.</small></div><button className={`toggle ${notifications ? "on" : ""}`} onClick={() => setNotifications(!notifications)}><span /></button></div>
                    <div className="setting-row"><div className="setting-symbol"><Moon size={18} /></div><div className="setting-copy"><strong>Dark appearance</strong><small>Premium dark security interface.</small></div><span className="setting-value">ENABLED</span></div>
                    <div className="setting-row"><div className="setting-symbol"><Globe size={18} /></div><div className="setting-copy"><strong>Language</strong><small>Interface language preference.</small></div><span className="setting-value">ENGLISH</span></div>
                  </section>
                  <section className="panel settings-panel">
                    <div className="panel-heading"><div><span className="eyebrow">SYSTEM INFORMATION</span><h3>Environment status</h3></div><Server size={19} className="muted-icon" /></div>
                    {[
                      ["Backend API", "Connected", "ok"],
                      ["Database", "PostgreSQL", "ok"],
                      ["AI security engine", "Active", "ok"],
                      ["Application version", "3.2", "info"],
                      ["Session type", "Guest / Local", "info"]
                    ].map(([k, v, s]) => <div className="system-row" key={k}><span>{k}</span><strong className={s}>{s === "ok" && <i />} {v}</strong></div>)}
                  </section>
                </div>
                <section className="panel account-panel">
                  <div className="panel-heading"><div><span className="eyebrow">ACCOUNT</span><h3>Session information</h3></div><Fingerprint size={19} className="muted-icon" /></div>
                  <div className="account-details"><div><small>Username</small><strong>{user?.username || "Guest User"}</strong></div><div><small>Email</small><strong>{user?.email || "Not available"}</strong></div><div><small>Role</small><strong>{user?.role || "user"}</strong></div></div>
                  <button className="danger-outline" onClick={signOut}><LogOut size={16} /> Reset guest session</button>
                </section>
              </motion.div>
            )}
          </AnimatePresence>

          <footer className="app-footer">
            <span>Â© 2026 PROMPTFIREWALL <i /> AI SECURITY PLATFORM</span>
            <span><span className="live-dot" /> SYSTEM OPERATIONAL <b>Â·</b> VERSION 3.2</span>
          </footer>
        </div>
      </main>
    </div>
  );
}



