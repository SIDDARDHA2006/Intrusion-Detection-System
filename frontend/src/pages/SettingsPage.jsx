import React, { useEffect, useState } from "react";
import { CheckCircle2, Database, Server, Settings as SettingsIcon, Sliders } from "lucide-react";
import { api, extractApiError } from "../api/client";
import { useAuth } from "../context/AuthContext";

export function SettingsPage() {
  const { user } = useAuth();
  const [settingsData, setSettingsData] = useState(null);
  const [thresholds, setThresholds] = useState({
    low_threshold: 0.2,
    medium_threshold: 0.45,
    high_threshold: 0.7,
    critical_threshold: 0.88,
  });
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    api
      .get("/settings")
      .then((res) => {
        setSettingsData(res.data);
        if (res.data?.risk_thresholds) {
          setThresholds({
            low_threshold: res.data.risk_thresholds.low_threshold,
            medium_threshold: res.data.risk_thresholds.medium_threshold,
            high_threshold: res.data.risk_thresholds.high_threshold,
            critical_threshold: res.data.risk_thresholds.critical_threshold,
          });
        }
      })
      .catch((err) => setError(extractApiError(err, "Failed to load system settings")))
      .finally(() => setLoading(false));
  }, []);

  const handleSaveThresholds = async (e) => {
    e.preventDefault();
    setMessage("");
    setError("");
    setSaving(true);
    try {
      const res = await api.put("/settings/risk-thresholds", thresholds);
      setThresholds({
        low_threshold: res.data.low_threshold,
        medium_threshold: res.data.medium_threshold,
        high_threshold: res.data.high_threshold,
        critical_threshold: res.data.critical_threshold,
      });
      setMessage("Risk policy thresholds persisted to PostgreSQL.");
    } catch (err) {
      setError(extractApiError(err, "Updating thresholds requires SOC Admin authentication."));
    } finally {
      setSaving(false);
    }
  };

  if (loading) return <div className="py-20 text-center text-sm text-cyan-300">Loading settings...</div>;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100 flex items-center gap-2.5">
          <SettingsIcon className="w-6 h-6 text-cyan-400" />
          System Configuration & Health
        </h1>
        <p className="text-sm text-slate-400 mt-0.5">
          Manage operational risk policy thresholds, verify PostgreSQL persistence, and inspect active ML versions
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="soc-card p-5 space-y-2 text-xs">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
            <Database className="w-4 h-4 text-cyan-400" />
            Database Status
          </div>
          <p className="text-slate-400">
            Backend: <span className="text-slate-200 font-mono">{settingsData?.database?.backend}</span>
          </p>
          <p className="text-slate-400">
            Database: <span className="text-slate-200 font-mono">{settingsData?.database?.database_name}</span>
          </p>
          <p className="text-slate-400">
            Status:{" "}
            <span className={settingsData?.database?.connected ? "text-emerald-400 font-semibold" : "text-rose-400"}>
              {settingsData?.database?.connected ? "Connected" : "Disconnected"}
            </span>
          </p>
        </div>

        <div className="soc-card p-5 space-y-2 text-xs">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
            <Server className="w-4 h-4 text-violet-400" />
            Model Registry
          </div>
          <p className="text-slate-400">
            Active Version:{" "}
            <span className="text-cyan-300 font-mono">{settingsData?.model?.active_version || "None"}</span>
          </p>
          <p className="text-slate-400">
            Available Versions:{" "}
            <span className="text-slate-200 font-mono">
              {(settingsData?.model?.available_versions || []).map((v) => v.version).join(", ") || "None"}
            </span>
          </p>
          <p className="text-slate-400">
            Dataset Mode:{" "}
            <span className="text-slate-200">
              {settingsData?.model?.is_demo_data ? "Demonstration Data" : "CICIDS2017"}
            </span>
          </p>
        </div>

        <div className="soc-card p-5 space-y-2 text-xs">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
            <CheckCircle2 className="w-4 h-4 text-emerald-400" />
            API Limits & Security
          </div>
          <p className="text-slate-400">
            Environment: <span className="text-slate-200 font-mono">{settingsData?.application?.environment}</span>
          </p>
          <p className="text-slate-400">
            Max CSV Size:{" "}
            <span className="text-slate-200 font-mono">{settingsData?.application?.max_upload_size_mb} MB</span>
          </p>
          <p className="text-slate-400">
            Rate Limit:{" "}
            <span className="text-slate-200 font-mono">
              {settingsData?.application?.rate_limit_per_minute} req/min
            </span>
          </p>
        </div>
      </div>

      {/* Risk Threshold Form */}
      <form onSubmit={handleSaveThresholds} className="soc-card p-6 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Sliders className="w-5 h-5 text-cyan-400" />
            <div>
              <h2 className="text-base font-semibold text-slate-100">Configurable Threat Risk Thresholds</h2>
              <p className="text-xs text-slate-400">
                Maps ANN attack probability (1 - P(BENIGN)) to SOC risk levels. Distinct from calibrated probability.
              </p>
            </div>
          </div>
          {user?.role !== "admin" && (
            <span className="text-xs text-amber-300 bg-amber-500/10 border border-amber-500/30 px-2.5 py-1 rounded-md">
              SOC Admin Sign-In required to save changes
            </span>
          )}
        </div>

        {message && (
          <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-300">
            {message}
          </div>
        )}
        {error && (
          <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">{error}</div>
        )}

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {[
            { key: "low_threshold", label: "LOW RISK Threshold" },
            { key: "medium_threshold", label: "MEDIUM RISK Threshold" },
            { key: "high_threshold", label: "HIGH RISK Threshold" },
            { key: "critical_threshold", label: "CRITICAL Threshold" },
          ].map((item) => (
            <div key={item.key}>
              <label className="block text-xs text-slate-400 mb-1">{item.label}</label>
              <input
                type="number"
                step="0.01"
                min="0.01"
                max="0.99"
                value={thresholds[item.key]}
                onChange={(e) =>
                  setThresholds((prev) => ({ ...prev, [item.key]: parseFloat(e.target.value) || 0 }))
                }
                className="soc-input w-full font-mono"
              />
            </div>
          ))}
        </div>

        <button
          type="submit"
          disabled={saving}
          className="px-5 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs transition disabled:opacity-50"
        >
          {saving ? "Saving..." : "Save Risk Policy"}
        </button>
      </form>
    </div>
  );
}
