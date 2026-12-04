import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  AlertOctagon,
  ArrowRight,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api, extractApiError } from "../api/client";
import { StatCard } from "../components/StatCard";
import { RiskBadge } from "../components/RiskBadge";
import { ShapDrawer } from "../components/ShapDrawer";

const PIE_COLORS = ["#06b6d4", "#f43f5e", "#8b5cf6", "#f59e0b", "#10b981", "#3b82f6", "#ec4899"];
const SEVERITY_COLORS = {
  BENIGN: "#10b981",
  "LOW RISK": "#06b6d4",
  "MEDIUM RISK": "#f59e0b",
  "HIGH RISK": "#f97316",
  CRITICAL: "#f43f5e",
};

export function OverviewPage() {
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [selectedId, setSelectedId] = useState(null);

  const loadStats = () => {
    setLoading(true);
    setError("");
    api
      .get("/dashboard/stats")
      .then((res) => setStats(res.data))
      .catch((err) => setError(extractApiError(err, "Unable to fetch dashboard statistics")))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    loadStats();
  }, []);

  if (loading && !stats) {
    return <div className="py-20 text-center text-sm text-cyan-300">Loading SOC telemetry...</div>;
  }

  if (error && !stats) {
    return (
      <div className="soc-card p-6 text-rose-300 border-rose-500/30">
        <p className="font-semibold">Failed to load Overview Dashboard</p>
        <p className="text-sm mt-1 text-slate-400">{error}</p>
        <button onClick={loadStats} className="mt-4 px-4 py-2 rounded-lg bg-slate-800 text-xs text-white">
          Retry
        </button>
      </div>
    );
  }

  const totalAnalysed = stats?.total_records_analysed || 0;
  const emptyDb = totalAnalysed === 0;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-50">
            Security Operations Overview
          </h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Real-time telemetry backed by PostgreSQL detections & TensorFlow ANN (
            <span className="font-mono text-cyan-300">{stats?.active_model_version || "unloaded"}</span>)
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <Link
            to="/analysis"
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs transition shadow-sm shadow-cyan-500/20"
          >
            Inspect Traffic
            <ArrowRight className="w-3.5 h-3.5" />
          </Link>
          <button
            onClick={loadStats}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800/90 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700 transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 gap-4">
        <StatCard
          title="Records Analysed"
          value={totalAnalysed.toLocaleString()}
          subtitle="Persisted flow predictions"
          icon={Activity}
          accent="cyan"
        />
        <StatCard
          title="Benign Traffic"
          value={(stats?.benign_traffic_count || 0).toLocaleString()}
          subtitle="Verified normal flows"
          icon={ShieldCheck}
          accent="emerald"
        />
        <StatCard
          title="Malicious Traffic"
          value={(stats?.malicious_traffic_count || 0).toLocaleString()}
          subtitle="Flagged intrusions"
          icon={ShieldAlert}
          accent="rose"
        />
        <StatCard
          title="Critical Threats"
          value={(stats?.critical_threats_count || 0).toLocaleString()}
          subtitle="Above critical threshold"
          icon={AlertOctagon}
          accent="amber"
        />
        <StatCard
          title="Detection Rate"
          value={`${(stats?.threat_detection_rate || 0).toFixed(2)}%`}
          subtitle="Malicious share of analysed"
          icon={Sparkles}
          accent="violet"
        />
      </div>

      {emptyDb && (
        <div className="soc-card p-6 border-cyan-500/30 bg-cyan-500/5 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-cyan-200">No Traffic Analysed Yet</h2>
            <p className="text-sm text-slate-400 mt-1">
              All overview metrics reflect actual persisted predictions. Upload a CICIDS2017 CSV in Traffic Analysis or
              start simulated test-split replay in Live Monitoring to populate real ANN detections.
            </p>
          </div>
          <div className="flex gap-2 shrink-0">
            <Link
              to="/monitoring"
              className="px-4 py-2 rounded-lg bg-violet-500/20 hover:bg-violet-500/30 text-violet-200 border border-violet-500/30 text-xs font-medium"
            >
              Open Live Monitoring
            </Link>
            <Link
              to="/analysis"
              className="px-4 py-2 rounded-lg bg-cyan-500 text-slate-950 text-xs font-semibold"
            >
              Upload CSV
            </Link>
          </div>
        </div>
      )}

      {/* Charts Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="soc-card p-5 lg:col-span-2">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-slate-100">Traffic Analysis Timeline</h3>
            <span className="text-[11px] text-slate-400">Recent analysis sessions</span>
          </div>
          {stats?.traffic_timeline?.length > 0 ? (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={stats.traffic_timeline}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="label" tick={{ fill: "#94a3b8", fontSize: 11 }} />
                  <YAxis tick={{ fill: "#94a3b8", fontSize: 11 }} />
                  <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                  <Legend wrapperStyle={{ fontSize: "12px" }} />
                  <Area type="monotone" dataKey="benign" stackId="1" stroke="#10b981" fill="#10b981" fillOpacity={0.25} name="Benign" />
                  <Area type="monotone" dataKey="malicious" stackId="1" stroke="#f43f5e" fill="#f43f5e" fillOpacity={0.35} name="Malicious" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-64 flex items-center justify-center text-sm text-slate-500">
              No batch timelines recorded yet.
            </div>
          )}
        </div>

        <div className="soc-card p-5">
          <h3 className="text-sm font-semibold text-slate-100 mb-3">Attack Category Distribution</h3>
          {stats?.attack_distribution?.length > 0 ? (
            <div className="space-y-3">
              <div className="h-44">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={stats.attack_distribution}
                      dataKey="count"
                      nameKey="category"
                      cx="50%"
                      cy="50%"
                      innerRadius={42}
                      outerRadius={72}
                      paddingAngle={2}
                    >
                      {stats.attack_distribution.map((entry, idx) => (
                        <Cell key={entry.category} fill={PIE_COLORS[idx % PIE_COLORS.length]} />
                      ))}
                    </Pie>
                    <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="space-y-1.5 max-h-28 overflow-y-auto pr-1">
                {stats.attack_distribution.map((entry, idx) => (
                  <div key={entry.category} className="flex items-center justify-between text-xs">
                    <span className="flex items-center gap-2 text-slate-300 truncate">
                      <span
                        className="w-2.5 h-2.5 rounded-xs shrink-0"
                        style={{ backgroundColor: PIE_COLORS[idx % PIE_COLORS.length] }}
                      />
                      {entry.category}
                    </span>
                    <span className="font-mono text-slate-400 tabular-nums">{entry.count}</span>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <div className="h-64 flex items-center justify-center text-sm text-slate-500">
              No predictions recorded yet.
            </div>
          )}
        </div>
      </div>

      {/* Severity Bar & Recent Alerts */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="soc-card p-5">
          <h3 className="text-sm font-semibold text-slate-100 mb-4">Threat Severity Distribution</h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={stats?.severity_distribution || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="level" tick={{ fill: "#94a3b8", fontSize: 10 }} />
                <YAxis tick={{ fill: "#94a3b8", fontSize: 11 }} />
                <Tooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "#334155", fontSize: 12 }} />
                <Bar dataKey="count" radius={[4, 4, 0, 0]} name="Detections">
                  {(stats?.severity_distribution || []).map((entry) => (
                    <Cell key={entry.level} fill={SEVERITY_COLORS[entry.level] || "#38bdf8"} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-card p-5 lg:col-span-2">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-slate-100">Recent Security Alerts</h3>
            <Link to="/threats" className="text-xs text-cyan-400 hover:underline font-medium">
              View All Threats →
            </Link>
          </div>

          {stats?.recent_alerts?.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 uppercase">
                    <th className="py-2 pr-3">ID</th>
                    <th className="py-2 pr-3">Category</th>
                    <th className="py-2 pr-3">Dst Port</th>
                    <th className="py-2 pr-3">Confidence</th>
                    <th className="py-2 pr-3">Risk</th>
                    <th className="py-2">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {stats.recent_alerts.map((a) => (
                    <tr key={a.prediction_id} className="hover:bg-slate-800/30 transition-colors">
                      <td className="py-2.5 pr-3 font-mono text-slate-300">#{a.prediction_id}</td>
                      <td className="py-2.5 pr-3 font-semibold text-rose-300">{a.attack_category}</td>
                      <td className="py-2.5 pr-3 font-mono text-slate-400">{a.destination_port ?? "N/A"}</td>
                      <td className="py-2.5 pr-3 font-mono text-cyan-300 tabular-nums">
                        {(a.prediction_confidence * 100).toFixed(1)}%
                      </td>
                      <td className="py-2.5 pr-3">
                        <RiskBadge level={a.risk_level} />
                      </td>
                      <td className="py-2.5">
                        <button
                          onClick={() => setSelectedId(a.prediction_id)}
                          className="text-violet-400 hover:text-violet-300 hover:underline font-medium"
                        >
                          Explain SHAP
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="py-12 text-center text-sm text-slate-500">
              No malicious security alerts detected yet.
            </div>
          )}
        </div>
      </div>

      {selectedId && <ShapDrawer detectionId={selectedId} onClose={() => setSelectedId(null)} />}
    </div>
  );
}
