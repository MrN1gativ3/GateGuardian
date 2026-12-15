import { Routes, Route, NavLink, useLocation, Navigate } from "react-router-dom";
import { useAuth, hasRole } from "./auth.jsx";
import { Spinner } from "./components/ui.jsx";
import Login from "./pages/Login.jsx";
import Overview from "./pages/Overview.jsx";
import Alerts from "./pages/Alerts.jsx";
import AlertDetail from "./pages/AlertDetail.jsx";
import Agents from "./pages/Agents.jsx";
import AgentDetail from "./pages/AgentDetail.jsx";
import Rules from "./pages/Rules.jsx";
import Hunt from "./pages/Hunt.jsx";
import Admin from "./pages/Admin.jsx";

const NAV = [
  { to: "/", label: "Overview", icon: GridIcon, end: true },
  { to: "/alerts", label: "Alerts", icon: BellIcon },
  { to: "/agents", label: "Agents", icon: ServerIcon },
  { to: "/hunt", label: "Hunt", icon: HuntIcon, admin: true },
  { to: "/rules", label: "Rules", icon: ShieldIcon, admin: true },
];

function RequireAuth({ children, role }) {
  const { user } = useAuth();
  const location = useLocation();
  if (user === undefined) return <Spinner />;
  if (!user) return <Navigate to="/login" replace state={{ from: location }} />;
  if (role && !hasRole(user, role)) {
    return (
      <div className="p-8 text-sm text-zinc-400">
        Your role ({user.role}) does not have access to this page.
      </div>
    );
  }
  return children;
}

export default function App() {
  const { user, logout } = useAuth();
  const location = useLocation();

  // Full-screen login, no shell.
  if (location.pathname === "/login") {
    return (
      <Routes>
        <Route path="/login" element={<Login />} />
      </Routes>
    );
  }

  return (
    <div className="flex h-full">
      {/* Sidebar */}
      <aside className="flex w-56 shrink-0 flex-col border-r border-surface-700 bg-surface-900">
        <div className="flex items-center gap-2.5 border-b border-surface-700 px-4 py-4">
          <img src="/logo_mark_dark.png" alt="" className="h-8 w-8 object-contain" />
          <div>
            <div className="text-sm font-bold tracking-tight text-zinc-100">
              GateGuardian
            </div>
            <div className="text-[10px] uppercase tracking-widest text-zinc-500">
              Security Console
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-1 px-2 py-3">
          {NAV.filter((item) => !item.admin || hasRole(user, "admin")).map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              className={({ isActive }) =>
                `flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors ${
                  isActive
                    ? "bg-brand-500/15 text-brand-400"
                    : "text-zinc-400 hover:bg-surface-800 hover:text-zinc-200"
                }`
              }
            >
              <Icon className="h-4 w-4" />
              {label}
            </NavLink>
          ))}
          {hasRole(user, "admin") && (
            <NavLink
              to="/admin"
              className={({ isActive }) =>
                `flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors ${
                  isActive
                    ? "bg-brand-500/15 text-brand-400"
                    : "text-zinc-400 hover:bg-surface-800 hover:text-zinc-200"
                }`
              }
            >
              <ShieldIcon className="h-4 w-4" />
              Admin
            </NavLink>
          )}
        </nav>

        <div className="border-t border-surface-700 px-4 py-3">
          <div className="flex items-center justify-between">
            <div className="min-w-0">
              <div className="truncate text-sm font-medium text-zinc-200">
                {user?.username}
              </div>
              <div className="text-xs uppercase tracking-wide text-zinc-500">
                {user?.role}
              </div>
            </div>
            <button
              onClick={logout}
              className="rounded px-2 py-1 text-xs text-zinc-400 hover:bg-surface-800 hover:text-zinc-200"
            >
              Sign out
            </button>
          </div>
        </div>
      </aside>

      {/* Content */}
      <main className="flex-1 overflow-y-auto">
        <Routes>
          <Route
            path="/"
            element={
              <RequireAuth>
                <Overview />
              </RequireAuth>
            }
          />
          <Route
            path="/alerts"
            element={
              <RequireAuth>
                <Alerts />
              </RequireAuth>
            }
          />
          <Route
            path="/alerts/:id"
            element={
              <RequireAuth>
                <AlertDetail />
              </RequireAuth>
            }
          />
          <Route
            path="/agents"
            element={
              <RequireAuth>
                <Agents />
              </RequireAuth>
            }
          />
          <Route
            path="/agents/:id"
            element={
              <RequireAuth>
                <AgentDetail />
              </RequireAuth>
            }
          />
          <Route
            path="/hunt"
            element={<RequireAuth role="admin"><Hunt /></RequireAuth>}
          />
          <Route
            path="/rules"
            element={<RequireAuth role="admin"><Rules /></RequireAuth>}
          />
          <Route
            path="/admin"
            element={
              <RequireAuth role="admin">
                <Admin />
              </RequireAuth>
            }
          />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </main>
    </div>
  );
}

// --- icons (inline, no dependency) -----------------------------------------

function GridIcon(props) {
  return (
    <svg viewBox="0 0 16 16" fill="currentColor" {...props}>
      <path d="M1 1h6v6H1V1zm8 0h6v6H9V1zM1 9h6v6H1V9zm8 0h6v6H9V9z" />
    </svg>
  );
}

function BellIcon(props) {
  return (
    <svg viewBox="0 0 16 16" fill="currentColor" {...props}>
      <path d="M8 1a4.5 4.5 0 00-4.5 4.5v2.2L2 10v1h12v-1l-1.5-2.3V5.5A4.5 4.5 0 008 1zm0 13a2 2 0 001.9-1.4H6.1A2 2 0 008 14z" />
    </svg>
  );
}

function ServerIcon(props) {
  return (
    <svg viewBox="0 0 16 16" fill="currentColor" {...props}>
      <path d="M2 2h12v5H2V2zm0 7h12v5H2V9zm2-5.5v2M4 9.5v2M12 4.5a1 1 0 110 2 1 1 0 010-2zm0 5a1 1 0 110 2 1 1 0 010-2z" />
    </svg>
  );
}

function ShieldIcon(props) {
  return (
    <svg viewBox="0 0 16 16" fill="currentColor" {...props}>
      <path d="M8 1L2.5 3v4c0 3.3 2.3 6.3 5.5 7 3.2-.7 5.5-3.7 5.5-7V3L8 1z" />
    </svg>
  );
}

function HuntIcon(props) {
  return (
    <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" {...props}>
      <circle cx="7" cy="7" r="4.5" />
      <path d="m10.5 10.5 3.5 3.5" />
    </svg>
  );
}
