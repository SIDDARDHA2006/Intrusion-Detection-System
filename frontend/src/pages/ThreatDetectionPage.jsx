import React, { useEffect, useState } from "react";
import { RefreshCw, Search, ShieldAlert } from "lucide-react";
import { api, extractApiError } from "../api/client";
import { RiskBadge } from "../components/RiskBadge";
import { ShapDrawer } from "../components/ShapDrawer";

export function ThreatDetectionPage() {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [riskFilter, setRiskFilter] = useState("");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [selectedId, setSelectedId] = useState(null);

  const loadThreats = () => {
    setLoading(true);
    setError("");
    const params = new URLSearchParams({
      page: String(page),
      page_size: "25",
      classification: "MALICIOUS",
    });
    if (riskFilter) params.set("risk_level", riskFilter);
    if (search.trim()) params.set("search", search.trim());

    api
      .get(`/detections?${params.toString()}`)
      .then((res) => {
        setItems(res.data.items || []);
        setTotal(res.data.total || 0);
      })
      .catch((err) => setError(extractApiError(err, "Failed to load threat detections")))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    loadThreats();
  }, [page, riskFilter]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-100 flex items-center gap-2.5">
            <ShieldAlert className="w-6 h-6 text-rose-400" />
            Threat Detection Console
          </h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Detected malicious traffic alerts persisted in PostgreSQL (network IPs/protocols shown when present in input)
          </p>
        </div>
        <button
          onClick={loadThreats}
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs border border-slate-700"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      {/* Filters */}
      <div className="soc-card p-4 flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && loadThreats()}
            placeholder="Search attack category, IP, protocol..."
            className="soc-input w-full pl-9"
          />
        </div>
        <select
          value={riskFilter}
          onChange={(e) => {
            setPage(1);
            setRiskFilter(e.target.value);
          }}
          className="soc-input"
        >
          <option value="">All Risk Levels</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH RISK">HIGH RISK</option>
          <option value="MEDIUM RISK">MEDIUM RISK</option>
          <option value="LOW RISK">LOW RISK</option>
        </select>
        <button
          onClick={() => {
            setPage(1);
            loadThreats();
          }}
          className="px-4 py-2 rounded-lg bg-cyan-500 text-slate-950 text-xs font-semibold"
        >
          Apply
        </button>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">{error}</div>
      )}

      <div className="soc-card p-5">
        {loading ? (
          <div className="py-12 text-center text-sm text-cyan-300">Loading threat detections...</div>
        ) : items.length === 0 ? (
          <div className="py-12 text-center text-sm text-slate-500">No malicious threats match the current filter.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 uppercase">
                  <th className="py-2.5 pr-3">Threat ID</th>
                  <th className="py-2.5 pr-3">Attack Category</th>
                  <th className="py-2.5 pr-3">Source IP</th>
                  <th className="py-2.5 pr-3">Destination IP</th>
                  <th className="py-2.5 pr-3">Protocol / Port</th>
                  <th className="py-2.5 pr-3">Confidence</th>
                  <th className="py-2.5 pr-3">Risk Level</th>
                  <th className="py-2.5 pr-3">Detected At</th>
                  <th className="py-2.5">SHAP</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {items.map((t) => (
                  <tr key={t.prediction_id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-3 font-mono text-slate-300">#{t.prediction_id}</td>
                    <td className="py-2.5 pr-3 font-semibold text-rose-300">{t.attack_category}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-400">{t.source_ip || "Not in CSV"}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-400">{t.destination_ip || "Not in CSV"}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-400">
                      {t.protocol || "N/A"} / {t.destination_port ?? "N/A"}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-cyan-300">
                      {(t.prediction_confidence * 100).toFixed(2)}%
                    </td>
                    <td className="py-2.5 pr-3">
                      <RiskBadge level={t.risk_level} />
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-400">
                      {new Date(t.timestamp).toLocaleString()}
                    </td>
                    <td className="py-2.5">
                      <button
                        onClick={() => setSelectedId(t.prediction_id)}
                        className="text-violet-400 hover:underline font-medium"
                      >
                        Explain
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="mt-4 flex items-center justify-between text-xs text-slate-400">
          <span>Total threats: {total}</span>
          <div className="flex gap-2">
            <button
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="px-3 py-1.5 rounded bg-slate-800 disabled:opacity-40"
            >
              Previous
            </button>
            <span className="px-2 py-1.5">Page {page}</span>
            <button
              disabled={page * 25 >= total}
              onClick={() => setPage((p) => p + 1)}
              className="px-3 py-1.5 rounded bg-slate-800 disabled:opacity-40"
            >
              Next
            </button>
          </div>
        </div>
      </div>

      {selectedId && <ShapDrawer detectionId={selectedId} onClose={() => setSelectedId(null)} />}
    </div>
  );
}
