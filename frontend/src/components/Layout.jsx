import React, { useEffect, useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Cpu,
  ExternalLink,
  FileSearch,
  History,
  LayoutDashboard,
  LogIn,
  LogOut,
  Menu,
  Settings,
  ShieldCheck,
  X,
} from "lucide-react";
import { api } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { AuthModal } from "./AuthModal";

const NAV_GROUPS = [
  {
    label: "Operations",
    items: [
      { to: "/", label: "Overview", icon: LayoutDashboard, end: true },
      { to: "/monitoring", label: "Live Monitoring", icon: Activity },
      { to: "/analysis", label: "Traffic Analysis", icon: FileSearch },
      { to: "/threats", label: "Threat Detection", icon: AlertTriangle },
    ],
  },
  {
    label: "Intelligence",
    items: [
      { to: "/analytics", label: "Attack Analytics", icon: BarChart3 },
      { to: "/model", label: "Model Performance", icon: Cpu },
      { to: "/history", label: "Detection History", icon: History },
    ],
  },
  {
    label: "System",
    items: [{ to: "/settings", label: "Settings", icon: Settings }],
  },
];

export function Layout() {
  const { user, logout } = useAuth();
  const [health, setHealth] = useState(null);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [authModalOpen, setAuthModalOpen] = useState(false);

  useEffect(() => {
    api
      .get("/health")
      .then((res) => setHealth(res.data))
      .catch(() => setHealth({ status: "offline", database_connected: false, model_loaded: false }));
  }, []);

  return (
    <div className="min-h-screen flex text-slate-100">
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/70 backdrop-blur-xs lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed lg:sticky top-0 inset-y-0 left-0 z-40 w-64 h-screen bg-[#080e1c]/95 backdrop-blur-md border-r border-slate-800/80 flex flex-col transition-transform duration-200 ${
          sidebarOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0"
        }`}
      >
        <div className="h-16 px-5 flex items-center justify-between border-b border-slate-800/80 shrink-0">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-gradient-to-br from-cyan-500/20 to-blue-600/20 border border-cyan-500/35 shadow-sm shadow-cyan-500/10">
              <ShieldCheck className="w-5 h-5 text-cyan-400" />
            </div>
            <div>
              <span className="font-bold tracking-tight text-slate-50 block leading-none text-base">
                NetSentinel
              </span>
              <span className="text-[10px] uppercase tracking-widest text-cyan-400/90 font-semibold mt-0.5 block">
                SOC Platform
              </span>
            </div>
          </div>
          <button
            className="lg:hidden text-slate-400 hover:text-white"
            onClick={() => setSidebarOpen(false)}
            aria-label="Close sidebar"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-5 overflow-y-auto">
          {NAV_GROUPS.map((group) => (
            <div key={group.label}>
              <p className="px-3 mb-1.5 text-[10px] font-semibold uppercase tracking-widest text-slate-500">
                {group.label}
              </p>
              <div className="space-y-1">
                {group.items.map(({ to, label, icon: Icon, end }) => (
                  <NavLink
                    key={to}
                    to={to}
                    end={end}
                    onClick={() => setSidebarOpen(false)}
                    className={({ isActive }) =>
                      `flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition ${
                        isActive
                          ? "bg-cyan-500/12 text-cyan-300 border border-cyan-500/30 shadow-sm shadow-cyan-950/50"
                          : "text-slate-400 hover:text-slate-100 hover:bg-slate-800/45 border border-transparent"
                      }`
                    }
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    <span>{label}</span>
                  </NavLink>
                ))}
              </div>
            </div>
          ))}
        </nav>

        <div className="p-4 border-t border-slate-800/80 space-y-2.5 text-xs bg-[#060b16]/60">
          <div className="flex items-center justify-between text-slate-400">
            <span>ANN Engine</span>
            <span className={health?.model_loaded ? "text-emerald-400 font-mono font-semibold" : "text-amber-400"}>
              {health?.model_loaded ? health.active_model_version : "Unloaded"}
            </span>
          </div>
          <div className="flex items-center justify-between text-slate-400">
            <span>Dataset</span>
            <span className="text-slate-200 font-mono">
              {health?.is_demo_data ? "Demo" : "CICIDS2017"}
            </span>
          </div>
          <div className="flex items-center justify-between text-slate-400">
            <span>PostgreSQL</span>
            <span className={health?.database_connected ? "text-emerald-400 font-medium" : "text-rose-400"}>
              {health?.database_connected ? "Connected" : "Offline"}
            </span>
          </div>
          <a
            href="http://127.0.0.1:8000/docs"
            target="_blank"
            rel="noreferrer"
            className="mt-2 pt-2 border-t border-slate-800/70 flex items-center justify-between text-slate-400 hover:text-cyan-300 transition"
          >
            <span>Swagger API Docs</span>
            <ExternalLink className="w-3.5 h-3.5" />
          </a>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 bg-[#080e1c]/85 backdrop-blur-md border-b border-slate-800/80 px-4 lg:px-8 flex items-center justify-between sticky top-0 z-20">
          <div className="flex items-center gap-3">
            <button
              className="lg:hidden p-2 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
              onClick={() => setSidebarOpen(true)}
              aria-label="Open menu"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-xs">
              <span
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full border font-medium ${
                  health?.status === "healthy"
                    ? "bg-emerald-500/10 text-emerald-300 border-emerald-500/30"
                    : "bg-amber-500/10 text-amber-300 border-amber-500/30"
                }`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    health?.status === "healthy" ? "bg-emerald-400 animate-pulse" : "bg-amber-400"
                  }`}
                />
                {health?.status === "healthy" ? "SOC Operational" : "Checking Services"}
              </span>
              {health?.active_model_version && (
                <span className="hidden sm:inline-flex items-center px-2.5 py-1 rounded-full bg-slate-800/80 text-slate-300 border border-slate-700/80 font-mono">
                  ANN {health.active_model_version}
                </span>
              )}
              {health?.is_demo_data && (
                <span className="px-2.5 py-1 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/30">
                  Demo Dataset Mode
                </span>
              )}
            </div>
          </div>

          <div className="flex items-center gap-3">
            {user ? (
              <div className="flex items-center gap-3">
                <div className="text-right hidden sm:block">
                  <p className="text-xs font-semibold text-slate-200">{user.full_name}</p>
                  <p className="text-[10px] text-cyan-400 uppercase tracking-widest font-semibold">
                    {user.role}
                  </p>
                </div>
                <button
                  onClick={logout}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800/90 hover:bg-slate-700 text-slate-200 border border-slate-700 transition"
                >
                  <LogOut className="w-3.5 h-3.5" />
                  Sign Out
                </button>
              </div>
            ) : (
              <button
                onClick={() => setAuthModalOpen(true)}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/35 transition"
              >
                <LogIn className="w-3.5 h-3.5" />
                Analyst Sign In
              </button>
            )}
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-8 max-w-[1600px] w-full mx-auto">
          <Outlet />
        </main>
      </div>

      {authModalOpen && <AuthModal onClose={() => setAuthModalOpen(false)} />}
    </div>
  );
}
