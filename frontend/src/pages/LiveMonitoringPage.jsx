import React, { useEffect, useRef, useState } from "react";
import { Activity, Pause, Play, Radio, RefreshCw, Info } from "lucide-react";
import { api, extractApiError } from "../api/client";
import { ClassificationBadge, RiskBadge } from "../components/RiskBadge";
import { ShapDrawer } from "../components/ShapDrawer";

export function LiveMonitoringPage() {
  const [records, setRecords] = useState([]);
  const [streaming, setStreaming] = useState(false);
  const [offset, setOffset] = useState(0);
  const [sampleInfo, setSampleInfo] = useState(null);
  const [error, setError] = useState("");
  const [selectedId, setSelectedId] = useState(null);
  const timerRef = useRef(null);

  const loadRecentFromDb = () => {
    api
      .get("/detections?page=1&page_size=25")
      .then((res) => setRecords(res.data.items || []))
      .catch((err) => setError(extractApiError(err, "Failed to load recent detections")));
  };

  useEffect(() => {
    loadRecentFromDb();
    return () => {
      if (timerRef.current) clearInterval(timerRef.current);
    };
  }, []);

  const stepSimulatedReplay = async (currentOffset) => {
    try {
      const sampleRes = await api.get(`/monitoring/sample?limit=5&offset=${currentOffset}`);
      setSampleInfo(sampleRes.data);
      const batchPayload = {
        records: sampleRes.data.records.map((r) => ({
          features: r.features,
          include_shap: false,
        })),
        source_name: `simulated_${sampleRes.data.source_file}`,
        analysis_type: "simulated_stream",
        include_shap_for_top_threats: true,
      };
      const predRes = await api.post("/predict/batch", batchPayload);
      setRecords((prev) => [...predRes.data.predictions, ...prev].slice(0, 50));
      setOffset((o) => o + 5);
    } catch (err) {
      setError(extractApiError(err, "Simulated monitoring step failed"));
      setStreaming(false);
    }
  };

  useEffect(() => {
    if (streaming) {
      stepSimulatedReplay(offset);
      timerRef.current = setInterval(() => {
        setOffset((prev) => {
          stepSimulatedReplay(prev + 5);
          return prev + 5;
        });
      }, 3500);
    } else if (timerRef.current) {
      clearInterval(timerRef.current);
    }
    return () => {
      if (timerRef.current) clearInterval(timerRef.current);
    };
  }, [streaming]);

  const threatsOnly = records.filter((r) => r.traffic_classification === "MALICIOUS");

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-2xl font-bold text-slate-100">Traffic Monitoring</h1>
            <span className="px-2.5 py-0.5 rounded-full text-[11px] font-medium bg-violet-500/15 text-violet-300 border border-violet-500/30">
              Simulated Dataset Replay
            </span>
          </div>
          <p className="text-sm text-slate-400 mt-0.5">
            Streams real held-out CICIDS2017 test flows through the TensorFlow ANN and persists detections to PostgreSQL
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            onClick={() => setStreaming((s) => !s)}
            className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold transition ${
              streaming
                ? "bg-rose-500/20 text-rose-300 border border-rose-500/40 hover:bg-rose-500/30"
                : "bg-cyan-500 text-slate-950 hover:bg-cyan-400"
            }`}
          >
            {streaming ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
            {streaming ? "Pause Simulated Stream" : "Start Simulated Stream"}
          </button>
          <button
            onClick={loadRecentFromDb}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs border border-slate-700"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        </div>
      </div>

      <div className="p-3.5 rounded-lg bg-slate-900/90 border border-slate-800 flex items-start gap-2.5 text-xs text-slate-300">
        <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
        <span>
          <strong>Honesty Notice:</strong> No live network NIC packet sniffer is attached in this environment. Clicking{" "}
          <em>Start Simulated Stream</em> replays authentic records from{" "}
          <code className="text-cyan-300">{sampleInfo?.source_file || "cicids2017_test_sample.csv"}</code> and evaluates
          them through the real ANN inference endpoint.
        </span>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">{error}</div>
      )}

      {/* Status bar */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="soc-card p-4 flex items-center justify-between">
          <div>
            <p className="text-xs text-slate-400">Monitoring Status</p>
            <p className="text-base font-semibold mt-1 flex items-center gap-2">
              <Radio className={`w-4 h-4 ${streaming ? "text-emerald-400 animate-pulse" : "text-slate-500"}`} />
              {streaming ? "Streaming Test Flows" : "Idle (Persisted View)"}
            </p>
          </div>
          <Activity className="w-5 h-5 text-cyan-400" />
        </div>
        <div className="soc-card p-4">
          <p className="text-xs text-slate-400">Recent Feed Buffer</p>
          <p className="text-xl font-bold font-mono text-slate-100 mt-1">{records.length} flows</p>
        </div>
        <div className="soc-card p-4">
          <p className="text-xs text-slate-400">Threats in Buffer</p>
          <p className="text-xl font-bold font-mono text-rose-400 mt-1">{threatsOnly.length} alerts</p>
        </div>
      </div>

      {/* Live Feed Table */}
      <div className="soc-card p-5">
        <h3 className="text-sm font-semibold text-slate-200 mb-4">Recent Traffic Classifications</h3>
        {records.length === 0 ? (
          <div className="py-12 text-center text-sm text-slate-500">
            No traffic records in feed yet. Start simulated replay or upload a CSV in Traffic Analysis.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 uppercase">
                  <th className="py-2.5 pr-3">ID</th>
                  <th className="py-2.5 pr-3">Timestamp</th>
                  <th className="py-2.5 pr-3">Classification</th>
                  <th className="py-2.5 pr-3">Attack Category</th>
                  <th className="py-2.5 pr-3">Dst Port</th>
                  <th className="py-2.5 pr-3">Attack Prob.</th>
                  <th className="py-2.5 pr-3">Risk Level</th>
                  <th className="py-2.5">Explain</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {records.map((r) => (
                  <tr key={r.prediction_id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-3 font-mono text-slate-300">#{r.prediction_id}</td>
                    <td className="py-2.5 pr-3 text-slate-400 font-mono">
                      {new Date(r.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="py-2.5 pr-3">
                      <ClassificationBadge classification={r.traffic_classification} />
                    </td>
                    <td className="py-2.5 pr-3 font-medium text-slate-200">{r.attack_category}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-400">{r.destination_port ?? "N/A"}</td>
                    <td className="py-2.5 pr-3 font-mono text-cyan-300">
                      {(r.attack_probability * 100).toFixed(2)}%
                    </td>
                    <td className="py-2.5 pr-3">
                      <RiskBadge level={r.risk_level} />
                    </td>
                    <td className="py-2.5">
                      <button
                        onClick={() => setSelectedId(r.prediction_id)}
                        className="text-violet-400 hover:underline font-medium"
                      >
                        SHAP
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {selectedId && <ShapDrawer detectionId={selectedId} onClose={() => setSelectedId(null)} />}
    </div>
  );
}
