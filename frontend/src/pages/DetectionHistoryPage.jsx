import React, { useEffect, useState } from "react";
import { Download, History, Search } from "lucide-react";
import { api, extractApiError } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { ClassificationBadge, RiskBadge } from "../components/RiskBadge";
import { ShapDrawer } from "../components/ShapDrawer";

export function DetectionHistoryPage() {
  const { user } = useAuth();
  const [items, setItems] = useState([]);
  const [batches, setBatches] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState("");
  const [classification, setClassification] = useState("");
  const [riskLevel, setRiskLevel] = useState("");
  const [startDate, setStartDate] = useState("");
  const [endDate, setEndDate] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [selectedId, setSelectedId] = useState(null);

  const loadHistory = (targetPage = page) => {
    setLoading(true);
    setError("");
    const params = new URLSearchParams({ page: String(targetPage), page_size: "25" });
    if (search.trim()) params.set("search", search.trim());
    if (classification) params.set("classification", classification);
    if (riskLevel) params.set("risk_level", riskLevel);
    if (startDate) params.set("start_date", `${startDate}T00:00:00Z`);
    if (endDate) params.set("end_date", `${endDate}T23:59:59Z`);

    api
      .get(`/history?${params.toString()}`)
      .then((res) => {
        setItems(res.data.items || []);
        setBatches(res.data.recent_analyses || []);
        setTotal(res.data.total || 0);
      })
      .catch((err) => setError(extractApiError(err, "Failed to load detection history")))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    loadHistory(page);
  }, [page, classification, riskLevel]);

  const handleExport = async () => {
    setError("");
    try {
      const params = new URLSearchParams();
      if (classification) params.set("classification", classification);
      if (riskLevel) params.set("risk_level", riskLevel);
      if (startDate) params.set("start_date", `${startDate}T00:00:00Z`);
      if (endDate) params.set("end_date", `${endDate}T23:59:59Z`);

      const res = await api.get(`/export?${params.toString()}`, { responseType: "blob" });
      const url = URL.createObjectURL(res.data);
      const a = document.createElement("a");
      a.href = url;
      a.download = "netsentinel_detection_history.csv";
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(
        extractApiError(
          err,
          "Export requires Analyst Sign In. Click 'Analyst Sign In' in the top right."
        )
      );
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 flex items-center gap-2.5">
            <History className="w-6 h-6 text-blue-600" />
            Detection History (PostgreSQL Archive)
          </h1>
          <p className="text-sm text-slate-500 mt-0.5">
            Search, filter, paginate, and export persisted network intrusion detection records
          </p>
        </div>

        <button
          onClick={handleExport}
          title={user ? "Export filtered detections as CSV" : "Sign in to export CSV"}
          className="btn-secondary"
        >
          <Download className="w-3.5 h-3.5" />
          Export CSV {!user && "(Sign In Required)"}
        </button>
      </div>

      {/* Filters */}
      <div className="soc-card p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3">
        <div className="relative lg:col-span-2">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                setPage(1);
                loadHistory(1);
              }
            }}
            placeholder="Search category, risk, IP..."
            className="soc-input w-full pl-9"
          />
        </div>
        <select
          value={classification}
          onChange={(e) => {
            setPage(1);
            setClassification(e.target.value);
          }}
          className="soc-input"
        >
          <option value="">All Traffic</option>
          <option value="MALICIOUS">MALICIOUS</option>
          <option value="BENIGN">BENIGN</option>
        </select>
        <select
          value={riskLevel}
          onChange={(e) => {
            setPage(1);
            setRiskLevel(e.target.value);
          }}
          className="soc-input"
        >
          <option value="">All Risk Levels</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH RISK">HIGH RISK</option>
          <option value="MEDIUM RISK">MEDIUM RISK</option>
          <option value="LOW RISK">LOW RISK</option>
          <option value="BENIGN">BENIGN</option>
        </select>
        <input
          type="date"
          value={startDate}
          onChange={(e) => setStartDate(e.target.value)}
          className="soc-input"
          aria-label="Start date"
        />
        <div className="flex gap-2">
          <input
            type="date"
            value={endDate}
            onChange={(e) => setEndDate(e.target.value)}
            className="soc-input flex-1 min-w-0"
            aria-label="End date"
          />
          <button
            onClick={() => {
              setPage(1);
              loadHistory(1);
            }}
            className="btn-primary px-3.5 shrink-0"
          >
            Go
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-rose-50 border border-rose-200 text-xs text-rose-700">{error}</div>
      )}

      {/* History Table */}
      <div className="soc-card p-5">
        {loading ? (
          <div className="py-12 text-center text-sm text-blue-600 font-medium">Querying PostgreSQL history...</div>
        ) : items.length === 0 ? (
          <div className="py-12 text-center text-sm text-slate-400">No detection records found.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500 uppercase">
                  <th className="py-2.5 pr-3">ID</th>
                  <th className="py-2.5 pr-3">Timestamp</th>
                  <th className="py-2.5 pr-3">Classification</th>
                  <th className="py-2.5 pr-3">Category</th>
                  <th className="py-2.5 pr-3">Attack Prob.</th>
                  <th className="py-2.5 pr-3">Risk Level</th>
                  <th className="py-2.5 pr-3">Dst Port</th>
                  <th className="py-2.5">SHAP</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {items.map((item) => (
                  <tr key={item.prediction_id} className="hover:bg-slate-50 transition-colors">
                    <td className="py-2.5 pr-3 font-mono text-slate-600">#{item.prediction_id}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-500">
                      {new Date(item.timestamp).toLocaleString()}
                    </td>
                    <td className="py-2.5 pr-3">
                      <ClassificationBadge classification={item.traffic_classification} />
                    </td>
                    <td className="py-2.5 pr-3 font-semibold text-slate-900">{item.attack_category}</td>
                    <td className="py-2.5 pr-3 font-mono font-semibold text-blue-700 tabular-nums">
                      {(item.attack_probability * 100).toFixed(2)}%
                    </td>
                    <td className="py-2.5 pr-3">
                      <RiskBadge level={item.risk_level} />
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-500">{item.destination_port ?? "N/A"}</td>
                    <td className="py-2.5">
                      <button
                        onClick={() => setSelectedId(item.prediction_id)}
                        className="text-indigo-600 hover:underline font-semibold"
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

        <div className="mt-4 flex items-center justify-between text-xs text-slate-500 pt-3 border-t border-slate-100">
          <span>Total records: {total.toLocaleString()}</span>
          <div className="flex items-center gap-2">
            <button
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="btn-secondary py-1 px-3"
            >
              Previous
            </button>
            <span className="px-2 font-medium text-slate-700">Page {page}</span>
            <button
              disabled={page * 25 >= total}
              onClick={() => setPage((p) => p + 1)}
              className="btn-secondary py-1 px-3"
            >
              Next
            </button>
          </div>
        </div>
      </div>

      {/* Recent Analysis Runs */}
      {batches.length > 0 && (
        <div className="soc-card p-5 overflow-x-auto">
          <h3 className="text-sm font-bold text-slate-900 mb-3">Recent Batch & Upload Sessions</h3>
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500 uppercase">
                <th className="py-2 pr-3">Session</th>
                <th className="py-2 pr-3">Type</th>
                <th className="py-2 pr-3">Source</th>
                <th className="py-2 pr-3">Total</th>
                <th className="py-2 pr-3">Malicious</th>
                <th className="py-2 pr-3">Critical</th>
                <th className="py-2">Created At</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {batches.map((b) => (
                <tr key={b.id}>
                  <td className="py-2 pr-3 font-mono text-slate-600">#{b.id}</td>
                  <td className="py-2 pr-3 font-medium text-blue-700">{b.analysis_type}</td>
                  <td className="py-2 pr-3 text-slate-800">{b.source_filename || "N/A"}</td>
                  <td className="py-2 pr-3 font-mono text-slate-700">{b.total_records}</td>
                  <td className="py-2 pr-3 font-mono font-semibold text-rose-600">{b.malicious_count}</td>
                  <td className="py-2 pr-3 font-mono font-semibold text-amber-600">{b.critical_count}</td>
                  <td className="py-2 font-mono text-slate-500">{new Date(b.created_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {selectedId && <ShapDrawer detectionId={selectedId} onClose={() => setSelectedId(null)} />}
    </div>
  );
}
