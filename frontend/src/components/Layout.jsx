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

  const docsUrl = `${window.location.protocol}//${window.location.hostname}:8000/docs`;

  return (
    <div className="min-h-screen flex bg-[#f8fafc] text-slate-900">
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-900/40 backdrop-blur-sm lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed lg:sticky top-0 inset-y-0 left-0 z-40 w-64 h-screen bg-white border-r border-slate-200 flex flex-col transition-transform duration-200 ${
          sidebarOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0"
        }`}
      >
        <div className="h-16 px-5 flex items-center justify-between border-b border-slate-200 shrink-0">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-blue-600 text-white shadow-sm shadow-blue-600/25">
              <ShieldCheck className="w-5 h-5" />
            </div>
            <div>
              <span className="font-bold tracking-tight text-slate-900 block leading-none text-base">
                NetSentinel
              </span>
              <span className="text-[10px] uppercase tracking-widest text-blue-600 font-semibold mt-0.5 block">
                Intrusion Defense
              </span>
            </div>
          </div>
          <button
            className="lg:hidden text-slate-400 hover:text-slate-700"
            onClick={() => setSidebarOpen(false)}
            aria-label="Close sidebar"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <nav className="flex-1 px-3 py-5 space-y-6 overflow-y-auto">
          {NAV_GROUPS.map((group) => (
            <div key={group.label}>
              <p className="px-3 mb-2 text-[10px] font-bold uppercase tracking-widest text-slate-400">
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
                          ? "bg-blue-50 text-blue-700 border border-blue-200/80 shadow-sm"
                          : "text-slate-600 hover:text-slate-900 hover:bg-slate-100/80 border border-transparent"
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

        <div className="p-4 border-t border-slate-200 space-y-2 text-xs bg-slate-50/70">
          <div className="flex items-center justify-between text-slate-500">
            <span>ANN Engine</span>
            <span className={health?.model_loaded ? "text-emerald-700 font-mono font-semibold" : "text-amber-600 font-medium"}>
              {health?.model_loaded ? health.active_model_version : "Unloaded"}
            </span>
          </div>
          <div className="flex items-center justify-between text-slate-500">
            <span>Dataset</span>
            <span className="text-slate-800 font-mono font-medium">
              {health?.is_demo_data ? "Demo" : "CICIDS2017"}
            </span>
          </div>
          <div className="flex items-center justify-between text-slate-500">
            <span>PostgreSQL</span>
            <span className={health?.database_connected ? "text-emerald-700 font-semibold" : "text-rose-600 font-semibold"}>
              {health?.database_connected ? "Connected" : "Offline"}
            </span>
          </div>
          <a
            href={docsUrl}
            target="_blank"
            rel="noreferrer"
            className="mt-2 pt-2.5 border-t border-slate-200 flex items-center justify-between text-slate-600 hover:text-blue-600 font-medium transition"
          >
            <span>Swagger API Docs</span>
            <ExternalLink className="w-3.5 h-3.5" />
          </a>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 bg-white/95 backdrop-blur-md border-b border-slate-200 px-4 lg:px-8 flex items-center justify-between sticky top-0 z-20">
          <div className="flex items-center gap-3">
            <button
              className="lg:hidden p-2 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100"
              onClick={() => setSidebarOpen(true)}
              aria-label="Open menu"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-xs">
              <span
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full border font-semibold ${
                  health?.status === "healthy"
                    ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                    : "bg-amber-50 text-amber-700 border-amber-200"
                }`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    health?.status === "healthy" ? "bg-emerald-500 animate-pulse" : "bg-amber-500"
                  }`}
                />
                {health?.status === "healthy" ? "SOC Operational" : "Checking Services"}
              </span>
              {health?.active_model_version && (
                <span className="hidden sm:inline-flex items-center px-2.5 py-1 rounded-full bg-slate-100 text-slate-700 border border-slate-200 font-mono font-medium">
                  ANN {health.active_model_version}
                </span>
              )}
              {health?.is_demo_data && (
                <span className="px-2.5 py-1 rounded-full bg-amber-50 text-amber-700 border border-amber-200 font-medium">
                  Demo Dataset Mode
                </span>
              )}
            </div>
          </div>

          <div className="flex items-center gap-3">
            {user ? (
              <div className="flex items-center gap-3">
                <div className="text-right hidden sm:block">
                  <p className="text-xs font-semibold text-slate-900">{user.full_name}</p>
                  <p className="text-[10px] text-blue-600 uppercase tracking-widest font-bold">
                    {user.role}
                  </p>
                </div>
                <button onClick={logout} className="btn-secondary py-1.5 px-3">
                  <LogOut className="w-3.5 h-3.5" />
                  Sign Out
                </button>
              </div>
            ) : (
              <button
                onClick={() => setAuthModalOpen(true)}
                className="btn-primary py-1.5 px-3.5"
              >
                <LogIn className="w-3.5 h-3.5" />
                Analyst Sign In
              </button>
            )}
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-8 max-w-[1520px] w-full mx-auto">
          <Outlet />
        </main>
      </div>

      {authModalOpen && <AuthModal onClose={() => setAuthModalOpen(false)} />}
    </div>
  );
}
