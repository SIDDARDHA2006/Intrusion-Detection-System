import React, { useState } from "react";
import {
  AlertTriangle,
  Cpu,
  Download,
  FileUp,
  Filter,
  Play,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { api, extractApiError } from "../api/client";
import { ClassificationBadge, RiskBadge } from "../components/RiskBadge";
import { ShapDrawer } from "../components/ShapDrawer";

const KEY_INSPECTOR_FIELDS = [
  "Destination Port",
  "Flow Duration",
  "Total Fwd Packets",
  "Total Backward Packets",
  "Total Length of Fwd Packets",
  "Total Length of Bwd Packets",
  "Flow Bytes/s",
  "Flow Packets/s",
  "Packet Length Mean",
  "SYN Flag Count",
  "ACK Flag Count",
  "PSH Flag Count",
  "Init_Win_bytes_forward",
  "Init_Win_bytes_backward",
];

export function TrafficAnalysisPage() {
  const [activeTab, setActiveTab] = useState("batch");

  // Batch CSV & Sample states
  const [file, setFile] = useState(null);
  const [uploading, setUploading] = useState(false);
  const [runningSample, setRunningSample] = useState(false);
  const [batchResult, setBatchResult] = useState(null);
  const [filterCls, setFilterCls] = useState("ALL");

  // Single-Flow Inspector states
  const [flowFeatures, setFlowFeatures] = useState(null);
  const [flowGroundTruth, setFlowGroundTruth] = useState(null);
  const [loadingSampleFlow, setLoadingSampleFlow] = useState(false);
  const [predictingSingle, setPredictingSingle] = useState(false);
  const [singleResult, setSingleResult] = useState(null);
  const [sampleCursor, setSampleCursor] = useState(0);

  const [error, setError] = useState("");
  const [selectedId, setSelectedId] = useState(null);

  const handleUpload = async (e) => {
    e.preventDefault();
    if (!file) {
      setError("Please select a .csv file first.");
      return;
    }
    setError("");
    setUploading(true);
    try {
      const formData = new FormData();
      formData.append("file", file);
      const res = await api.post("/traffic/upload", formData, {
        headers: { "Content-Type": "multipart/form-data" },
      });
      setBatchResult(res.data);
    } catch (err) {
      setError(extractApiError(err, "CSV upload analysis failed"));
    } finally {
      setUploading(false);
    }
  };

  const runHeldOutSampleBatch = async () => {
    setError("");
    setRunningSample(true);
    try {
      const sampleRes = await api.get("/monitoring/sample?limit=50&offset=0");
      const res = await api.post("/predict/batch", {
        records: sampleRes.data.records.map((r) => ({ features: r.features, include_shap: false })),
        source_name: sampleRes.data.source_file,
        analysis_type: "sample_batch",
        include_shap_for_top_threats: true,
      });
      setBatchResult(res.data);
    } catch (err) {
      setError(extractApiError(err, "Sample batch prediction failed"));
    } finally {
      setRunningSample(false);
    }
  };

  const loadSingleSampleFlow = async () => {
    setError("");
    setLoadingSampleFlow(true);
    setSingleResult(null);
    try {
      const res = await api.get(`/monitoring/sample?limit=1&offset=${sampleCursor}`);
      const rec = res.data.records?.[0];
      if (rec) {
        setFlowFeatures(rec.features);
        setFlowGroundTruth(rec.ground_truth_label || null);
        setSampleCursor((c) => c + 7);
      }
    } catch (err) {
      setError(extractApiError(err, "Could not load sample flow"));
    } finally {
      setLoadingSampleFlow(false);
    }
  };

  const runSingleFlowPrediction = async (e) => {
    e.preventDefault();
    if (!flowFeatures) {
      setError("Load a real held-out sample flow first before running inspection.");
      return;
    }
    setError("");
    setPredictingSingle(true);
    try {
      const res = await api.post("/predict", {
        features: flowFeatures,
        destination_port: Number(flowFeatures["Destination Port"] || 0),
        include_shap: true,
      });
      setSingleResult(res.data);
    } catch (err) {
      setError(extractApiError(err, "Single-flow ANN prediction failed"));
    } finally {
      setPredictingSingle(false);
    }
  };

  const downloadReportCsv = () => {
    if (!batchResult?.predictions?.length) return;
    const headers = [
      "prediction_id",
      "traffic_classification",
      "attack_category",
      "attack_probability",
      "prediction_confidence",
      "risk_score",
      "risk_level",
      "destination_port",
      "timestamp",
    ];
    const lines = [
      headers.join(","),
      ...batchResult.predictions.map((p) =>
        [
          p.prediction_id,
          p.traffic_classification,
          `"${p.attack_category}"`,
          p.attack_probability,
          p.prediction_confidence,
          p.risk_score,
          `"${p.risk_level}"`,
          p.destination_port ?? "",
          p.timestamp,
        ].join(",")
      ),
    ];
    const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `netsentinel_analysis_${batchResult.analysis_id}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const filteredPredictions = (batchResult?.predictions || []).filter((p) =>
    filterCls === "ALL" ? true : p.traffic_classification === filterCls
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-50">Traffic Analysis & CSV Inspection</h1>
          <p className="text-sm text-slate-400 mt-0.5">
            Run batch CSV flow scoring or inspect individual network flows with real-time SHAP explanations
          </p>
        </div>
        <div className="inline-flex rounded-lg bg-[#080e1c] p-1 border border-slate-800">
          <button
            type="button"
            onClick={() => setActiveTab("batch")}
            className={`px-3.5 py-1.5 rounded-md text-xs font-semibold transition ${
              activeTab === "batch"
                ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/30"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            Batch CSV Analysis
          </button>
          <button
            type="button"
            onClick={() => setActiveTab("single")}
            className={`px-3.5 py-1.5 rounded-md text-xs font-semibold transition ${
              activeTab === "single"
                ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/30"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            Single-Flow Inspector
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
          {error}
        </div>
      )}

      {activeTab === "batch" ? (
        <>
          <div className="flex justify-end">
            <button
              onClick={runHeldOutSampleBatch}
              disabled={runningSample}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-violet-500/20 hover:bg-violet-500/30 text-violet-200 border border-violet-500/30 text-xs font-semibold transition disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5" />
              {runningSample ? "Running 50 Test Flows..." : "Quick Analyze 50 Held-Out Test Flows"}
            </button>
          </div>

          <form onSubmit={handleUpload} className="soc-card p-6">
            <div className="flex flex-col md:flex-row items-stretch md:items-center gap-4">
              <label className="flex-1 border-2 border-dashed border-slate-700 hover:border-cyan-500/60 rounded-xl p-5 flex items-center gap-4 cursor-pointer transition bg-[#070d1a]">
                <div className="p-3 rounded-lg bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
                  <FileUp className="w-6 h-6" />
                </div>
                <div className="min-w-0">
                  <p className="text-sm font-semibold text-slate-200 truncate">
                    {file ? file.name : "Select network traffic CSV file (.csv, max 25 MB / 5,000 rows)"}
                  </p>
                  <p className="text-xs text-slate-400 mt-0.5">
                    {file
                      ? `${(file.size / 1024).toFixed(1)} KB ready for ANN classification`
                      : "Supports CICIDS2017 flow feature headers; malformed or non-CSV files are rejected"}
                  </p>
                </div>
                <input
                  type="file"
                  accept=".csv,text/csv"
                  className="hidden"
                  onChange={(e) => setFile(e.target.files?.[0] || null)}
                />
              </label>
              <button
                type="submit"
                disabled={uploading || !file}
                className="px-6 py-3.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition disabled:opacity-50 shrink-0"
              >
                {uploading ? "Analysing Flows..." : "Run ANN Analysis"}
              </button>
            </div>
          </form>

          {batchResult && (
            <div className="space-y-4">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
                <div className="soc-card p-4">
                  <p className="text-xs text-slate-400">Total Analysed</p>
                  <p className="text-xl font-bold font-mono text-slate-100 mt-1">{batchResult.total_records}</p>
                </div>
                <div className="soc-card p-4">
                  <p className="text-xs text-slate-400">Benign Flows</p>
                  <p className="text-xl font-bold font-mono text-emerald-400 mt-1 flex items-center gap-1.5">
                    <ShieldCheck className="w-4 h-4" />
                    {batchResult.benign_count}
                  </p>
                </div>
                <div className="soc-card p-4">
                  <p className="text-xs text-slate-400">Malicious Flows</p>
                  <p className="text-xl font-bold font-mono text-rose-400 mt-1 flex items-center gap-1.5">
                    <AlertTriangle className="w-4 h-4" />
                    {batchResult.malicious_count}
                  </p>
                </div>
                <div className="soc-card p-4">
                  <p className="text-xs text-slate-400">Critical Alerts</p>
                  <p className="text-xl font-bold font-mono text-amber-400 mt-1">{batchResult.critical_count}</p>
                </div>
              </div>

              <div className="soc-card p-5">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4">
                  <div className="flex items-center gap-2">
                    <Filter className="w-4 h-4 text-slate-400" />
                    <select
                      value={filterCls}
                      onChange={(e) => setFilterCls(e.target.value)}
                      className="soc-input py-1.5 text-xs"
                    >
                      <option value="ALL">All Classifications ({batchResult.predictions.length})</option>
                      <option value="MALICIOUS">Malicious Only ({batchResult.malicious_count})</option>
                      <option value="BENIGN">Benign Only ({batchResult.benign_count})</option>
                    </select>
                  </div>
                  <button
                    onClick={downloadReportCsv}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Download Prediction Report (CSV)
                  </button>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-slate-800 text-slate-400 uppercase">
                        <th className="py-2 pr-3">ID</th>
                        <th className="py-2 pr-3">Classification</th>
                        <th className="py-2 pr-3">Category</th>
                        <th className="py-2 pr-3">Attack Prob.</th>
                        <th className="py-2 pr-3">Confidence</th>
                        <th className="py-2 pr-3">Risk</th>
                        <th className="py-2 pr-3">Dst Port</th>
                        <th className="py-2">SHAP</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {filteredPredictions.slice(0, 200).map((p) => (
                        <tr key={p.prediction_id} className="hover:bg-slate-800/30">
                          <td className="py-2.5 pr-3 font-mono text-slate-300">#{p.prediction_id}</td>
                          <td className="py-2.5 pr-3">
                            <ClassificationBadge classification={p.traffic_classification} />
                          </td>
                          <td className="py-2.5 pr-3 font-medium text-slate-200">{p.attack_category}</td>
                          <td className="py-2.5 pr-3 font-mono text-cyan-300 tabular-nums">
                            {(p.attack_probability * 100).toFixed(2)}%
                          </td>
                          <td className="py-2.5 pr-3 font-mono text-slate-300 tabular-nums">
                            {(p.prediction_confidence * 100).toFixed(2)}%
                          </td>
                          <td className="py-2.5 pr-3">
                            <RiskBadge level={p.risk_level} />
                          </td>
                          <td className="py-2.5 pr-3 font-mono text-slate-400">
                            {p.destination_port ?? "N/A"}
                          </td>
                          <td className="py-2.5">
                            <button
                              onClick={() => setSelectedId(p.prediction_id)}
                              className="text-violet-400 hover:underline font-medium"
                            >
                              Inspect
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}
        </>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
          <form onSubmit={runSingleFlowPrediction} className="soc-card p-5 lg:col-span-2 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
              <div>
                <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                  <Cpu className="w-4 h-4 text-cyan-400" />
                  Single-Flow Feature Inspector (`POST /api/predict`)
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Load an authentic held-out CICIDS2017 flow, adjust telemetry fields, and run ANN + SHAP inference
                </p>
              </div>
              <button
                type="button"
                onClick={loadSingleSampleFlow}
                disabled={loadingSampleFlow}
                className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 text-xs font-semibold shrink-0"
              >
                {loadingSampleFlow ? "Loading..." : "Load Held-Out Flow"}
              </button>
            </div>

            {flowFeatures ? (
              <>
                {flowGroundTruth && (
                  <div className="text-xs text-slate-400">
                    Dataset Label (for verification):{" "}
                    <span className="font-mono text-violet-300 font-semibold">{flowGroundTruth}</span>
                  </div>
                )}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  {KEY_INSPECTOR_FIELDS.map((field) => (
                    <div key={field}>
                      <label className="block text-[11px] text-slate-400 mb-1 truncate">{field}</label>
                      <input
                        type="number"
                        step="any"
                        value={flowFeatures[field] ?? 0}
                        onChange={(e) =>
                          setFlowFeatures((prev) => ({
                            ...prev,
                            [field]: parseFloat(e.target.value) || 0,
                          }))
                        }
                        className="soc-input w-full font-mono text-xs"
                      />
                    </div>
                  ))}
                </div>
                <button
                  type="submit"
                  disabled={predictingSingle}
                  className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs transition"
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  {predictingSingle ? "Predicting..." : "Run Single-Flow Prediction & SHAP"}
                </button>
              </>
            ) : (
              <div className="py-12 text-center text-sm text-slate-500">
                Click <strong className="text-cyan-300">Load Held-Out Flow</strong> to populate all 78 CICIDS2017 flow
                features from the test split.
              </div>
            )}
          </form>

          <div className="soc-card p-5 space-y-4">
            <h3 className="text-sm font-semibold text-slate-100 border-b border-slate-800 pb-3">
              Prediction & SHAP Output
            </h3>
            {singleResult ? (
              <div className="space-y-4 text-xs">
                <div className="flex items-center justify-between">
                  <ClassificationBadge classification={singleResult.traffic_classification} />
                  <RiskBadge level={singleResult.risk_level} />
                </div>
                <div className="grid grid-cols-2 gap-2.5">
                  <div className="p-3 rounded-lg bg-[#070d1a] border border-slate-800">
                    <span className="text-slate-400 block">Attack Category</span>
                    <span className="font-semibold text-slate-100 text-sm">{singleResult.attack_category}</span>
                  </div>
                  <div className="p-3 rounded-lg bg-[#070d1a] border border-slate-800">
                    <span className="text-slate-400 block">Attack Prob.</span>
                    <span className="font-mono font-semibold text-cyan-300 text-sm">
                      {(singleResult.attack_probability * 100).toFixed(2)}%
                    </span>
                  </div>
                </div>
                <div>
                  <p className="text-[11px] uppercase text-slate-400 mb-2 font-semibold">
                    Top SHAP Feature Influences
                  </p>
                  <div className="space-y-1.5">
                    {(singleResult.shap_explanation?.top_contributions || []).slice(0, 6).map((c) => (
                      <div key={c.feature} className="flex items-center justify-between gap-2">
                        <span className="text-slate-300 truncate">{c.feature}</span>
                        <span
                          className={`font-mono shrink-0 ${
                            c.shap_value >= 0 ? "text-rose-400" : "text-cyan-400"
                          }`}
                        >
                          {c.shap_value >= 0 ? "+" : ""}
                          {c.shap_value.toFixed(4)}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
                <button
                  onClick={() => setSelectedId(singleResult.prediction_id)}
                  className="w-full py-2 rounded-lg bg-violet-500/20 hover:bg-violet-500/30 text-violet-200 border border-violet-500/30 font-semibold"
                >
                  Open Full SHAP Breakdown
                </button>
              </div>
            ) : (
              <div className="py-12 text-center text-xs text-slate-500">
                Run a prediction to inspect real-time ANN probabilities and SHAP attributions.
              </div>
            )}
          </div>
        </div>
      )}

      {selectedId && <ShapDrawer detectionId={selectedId} onClose={() => setSelectedId(null)} />}
    </div>
  );
}
