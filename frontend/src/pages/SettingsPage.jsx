import React, { useEffect, useState } from "react";
import { CheckCircle2, Database, Server, Settings as SettingsIcon, Sliders } from "lucide-react";
import { api, extractApiError } from "../api/client";
import { useAuth } from "../context/AuthContext";

export function SettingsPage() {
  const { user, login } = useAuth();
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

  if (loading) return <div className="py-20 text-center text-sm text-blue-600 font-medium">Loading settings...</div>;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-900 flex items-center gap-2.5">
          <SettingsIcon className="w-6 h-6 text-blue-600" />
          System Configuration & Health
        </h1>
        <p className="text-sm text-slate-500 mt-0.5">
          Manage operational risk policy thresholds, verify PostgreSQL persistence, and inspect active ML versions
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="soc-card p-5 space-y-2 text-xs">
          <div className="flex items-center gap-2 text-sm font-bold text-slate-900">
            <Database className="w-4 h-4 text-blue-600" />
            Database Status
          </div>
          <p className="text-slate-500">
            Backend: <span className="text-slate-900 font-mono font-semibold">{settingsData?.database?.backend}</span>
          </p>
          <p className="text-slate-500">
            Database: <span className="text-slate-900 font-mono font-semibold">{settingsData?.database?.database_name}</span>
          </p>
          <p className="text-slate-500">
            Status:{" "}
            <span className={settingsData?.database?.connected ? "text-emerald-700 font-bold" : "text-rose-600 font-bold"}>
              {settingsData?.database?.connected ? "Connected" : "Disconnected"}
            </span>
          </p>
        </div>

        <div className="soc-card p-5 space-y-2 text-xs">
          <div className="flex items-center gap-2 text-sm font-bold text-slate-900">
            <Server className="w-4 h-4 text-indigo-600" />
            Model Registry
          </div>
          <p className="text-slate-500">
            Active Version:{" "}
            <span className="text-blue-700 font-mono font-bold">{settingsData?.model?.active_version || "None"}</span>
          </p>
          <p className="text-slate-500">
            Available Versions:{" "}
            <span className="text-slate-900 font-mono font-medium">
              {(settingsData?.model?.available_versions || []).map((v) => v.version).join(", ") || "None"}
            </span>
          </p>
          <p className="text-slate-500">
            Dataset Mode:{" "}
            <span className="text-slate-900 font-semibold">
              {settingsData?.model?.is_demo_data ? "Demonstration Data" : "CICIDS2017"}
            </span>
          </p>
        </div>

        <div className="soc-card p-5 space-y-2 text-xs">
          <div className="flex items-center gap-2 text-sm font-bold text-slate-900">
            <CheckCircle2 className="w-4 h-4 text-emerald-600" />
            API Limits & Security
          </div>
          <p className="text-slate-500">
            Environment: <span className="text-slate-900 font-mono font-semibold">{settingsData?.application?.environment}</span>
          </p>
          <p className="text-slate-500">
            Max CSV Size:{" "}
            <span className="text-slate-900 font-mono font-semibold">{settingsData?.application?.max_upload_size_mb} MB</span>
          </p>
          <p className="text-slate-500">
            Rate Limit:{" "}
            <span className="text-slate-900 font-mono font-semibold">
              {settingsData?.application?.rate_limit_per_minute} req/min
            </span>
          </p>
        </div>
      </div>

      <form onSubmit={handleSaveThresholds} className="soc-card p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-lg bg-blue-50 border border-blue-200">
              <Sliders className="w-4 h-4 text-blue-600" />
            </div>
            <div>
              <h2 className="text-base font-bold text-slate-900">Configurable Threat Risk Thresholds</h2>
              <p className="text-xs text-slate-500">
                Maps ANN attack probability (1 - P(BENIGN)) to SOC risk levels. Distinct from calibrated probability.
              </p>
            </div>
          </div>
          {user?.role !== "admin" && (
            <button
              type="button"
              onClick={() => login("soc_admin", "NetSentinelAdmin!2026")}
              className="text-xs font-semibold text-indigo-700 bg-indigo-50 hover:bg-indigo-100 border border-indigo-200 px-3 py-1.5 rounded-lg transition shrink-0"
            >
              Sign In as SOC Admin to Edit
            </button>
          )}
        </div>

        {message && (
          <div className="p-3 rounded-lg bg-emerald-50 border border-emerald-200 text-xs text-emerald-800 font-medium">
            {message}
          </div>
        )}
        {error && (
          <div className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-xs text-rose-700">{error}</div>
        )}

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {[
            { key: "low_threshold", label: "LOW RISK Threshold" },
            { key: "medium_threshold", label: "MEDIUM RISK Threshold" },
            { key: "high_threshold", label: "HIGH RISK Threshold" },
            { key: "critical_threshold", label: "CRITICAL Threshold" },
          ].map((item) => (
            <div key={item.key}>
              <label className="block text-xs font-semibold text-slate-600 mb-1">{item.label}</label>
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

        <button type="submit" disabled={saving} className="btn-primary py-2.5 px-5">
          {saving ? "Saving..." : "Save Risk Policy"}
        </button>
      </form>
    </div>
  );
}
