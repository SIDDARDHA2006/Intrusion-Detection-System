import React, { useEffect, useState } from "react";
import { CheckCircle2, Cpu, Info, Maximize2 } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api, artifactUrl, extractApiError } from "../api/client";
import { ImageLightbox } from "../components/ImageLightbox";

const EVAL_PLOTS = [
  { file: "confusion_matrix.png", title: "Confusion Matrix (Test Split)" },
  { file: "roc_curve.png", title: "Multiclass ROC Curves" },
  { file: "precision_recall_curve.png", title: "Precision-Recall Curves" },
  { file: "model_comparison.png", title: "ANN vs Baseline Models" },
  { file: "training_accuracy.png", title: "Training vs Validation Accuracy" },
  { file: "training_loss.png", title: "Training vs Validation Loss" },
  { file: "shap_global_importance.png", title: "Global SHAP Feature Importance" },
];

export function ModelPerformancePage() {
  const [metrics, setMetrics] = useState(null);
  const [info, setInfo] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [lightbox, setLightbox] = useState(null);

  useEffect(() => {
    Promise.all([api.get("/model/metrics"), api.get("/model/info")])
      .then(([mRes, iRes]) => {
        setMetrics(mRes.data);
        setInfo(iRes.data);
      })
      .catch((err) => setError(extractApiError(err, "Failed to load model metrics")))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <div className="py-20 text-center text-sm text-blue-600 font-medium">Loading model evaluation...</div>;
  if (error) return <div className="soc-card p-6 text-rose-700 border-rose-200">{error}</div>;

  const ann = metrics?.ann_metrics || {};
  const meta = info?.metadata || {};
  const classes = metrics?.classes || [];
  const cm = ann.confusion_matrix || [];
  const report = ann.classification_report || {};
  const hist = metrics?.training_history || {};

  const epochsData = (hist.loss || []).map((lossVal, idx) => ({
    epoch: idx + 1,
    accuracy: Number((hist.accuracy?.[idx] || 0).toFixed(4)),
    val_accuracy: Number((hist.val_accuracy?.[idx] || 0).toFixed(4)),
    loss: Number(lossVal.toFixed(4)),
    val_loss: Number((hist.val_loss?.[idx] || 0).toFixed(4)),
  }));

  const comparisonRows = Object.entries(metrics?.model_comparison || {}).map(([name, m]) => ({
    model: name,
    accuracy: Number(((m.accuracy || 0) * 100).toFixed(2)),
    f1_macro: Number(((m.f1_macro || 0) * 100).toFixed(2)),
    f1_weighted: Number(((m.f1_weighted || 0) * 100).toFixed(2)),
    roc_auc: m.roc_auc_macro ? Number((m.roc_auc_macro * 100).toFixed(2)) : null,
    inference_ms_per_1k: m.inference_ms_per_1k,
  }));

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 flex items-center gap-2.5">
            <Cpu className="w-6 h-6 text-blue-600" />
            ANN Model Performance & Evaluation
          </h1>
          <p className="text-sm text-slate-500 mt-0.5">
            Active Version <span className="text-blue-700 font-mono font-semibold">{metrics?.version}</span> •{" "}
            {meta?.dataset?.name} ({meta?.dataset?.split_counts?.test?.toLocaleString()} held-out test flows)
          </p>
        </div>
        <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200">
          <CheckCircle2 className="w-3.5 h-3.5" />
          Verified Held-Out Evaluation
        </span>
      </div>

      {/* Primary Metrics Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        {[
          { label: "Test Accuracy", val: `${((ann.accuracy || 0) * 100).toFixed(2)}%` },
          { label: "Macro Precision", val: `${((ann.precision_macro || 0) * 100).toFixed(2)}%` },
          { label: "Macro Recall", val: `${((ann.recall_macro || 0) * 100).toFixed(2)}%` },
          { label: "Macro F1", val: `${((ann.f1_macro || 0) * 100).toFixed(2)}%` },
          { label: "Weighted F1", val: `${((ann.f1_weighted || 0) * 100).toFixed(2)}%` },
          { label: "Macro ROC-AUC", val: ann.roc_auc_macro ? ann.roc_auc_macro.toFixed(4) : "N/A" },
        ].map((card) => (
          <div key={card.label} className="soc-card p-4">
            <p className="text-[11px] font-semibold uppercase text-slate-500">{card.label}</p>
            <p className="text-xl font-bold font-mono text-blue-700 mt-1 tabular-nums">{card.val}</p>
          </div>
        ))}
      </div>

      {metrics?.selection_rationale && (
        <div className="soc-card p-4 border-blue-200 bg-blue-50/70 flex items-start gap-3 text-xs text-slate-700 leading-relaxed">
          <Info className="w-4 h-4 text-blue-600 shrink-0 mt-0.5" />
          <div>
            <p className="font-bold text-slate-900 mb-1">Objective Model Comparison & Architecture Rationale</p>
            <p>{metrics.selection_rationale}</p>
          </div>
        </div>
      )}

      {/* Training History Recharts */}
      {epochsData.length > 0 && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <div className="soc-card p-5">
            <h3 className="text-sm font-bold text-slate-900 mb-3">Training vs Validation Accuracy</h3>
            <div className="h-60">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={epochsData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis dataKey="epoch" tick={{ fill: "#64748b", fontSize: 11 }} />
                  <YAxis domain={["auto", 1]} tick={{ fill: "#64748b", fontSize: 11 }} />
                  <Tooltip contentStyle={{ backgroundColor: "#ffffff", borderColor: "#cbd5e1", fontSize: 12 }} />
                  <Legend wrapperStyle={{ fontSize: "12px" }} />
                  <Line type="monotone" dataKey="accuracy" stroke="#2563eb" strokeWidth={2} dot={false} name="Train Acc" />
                  <Line type="monotone" dataKey="val_accuracy" stroke="#059669" strokeWidth={2} dot={false} name="Val Acc" />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="soc-card p-5">
            <h3 className="text-sm font-bold text-slate-900 mb-3">Training vs Validation Loss</h3>
            <div className="h-60">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={epochsData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis dataKey="epoch" tick={{ fill: "#64748b", fontSize: 11 }} />
                  <YAxis tick={{ fill: "#64748b", fontSize: 11 }} />
                  <Tooltip contentStyle={{ backgroundColor: "#ffffff", borderColor: "#cbd5e1", fontSize: 12 }} />
                  <Legend wrapperStyle={{ fontSize: "12px" }} />
                  <Line type="monotone" dataKey="loss" stroke="#e11d48" strokeWidth={2} dot={false} name="Train Loss" />
                  <Line type="monotone" dataKey="val_loss" stroke="#d97706" strokeWidth={2} dot={false} name="Val Loss" />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      )}

      {/* Baseline Model Comparison */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="soc-card p-5">
          <h3 className="text-sm font-bold text-slate-900 mb-3">Baseline Comparison (%)</h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={comparisonRows}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis dataKey="model" tick={{ fill: "#64748b", fontSize: 10 }} />
                <YAxis domain={[0, 100]} tick={{ fill: "#64748b", fontSize: 11 }} />
                <Tooltip contentStyle={{ backgroundColor: "#ffffff", borderColor: "#cbd5e1", fontSize: 12 }} />
                <Legend wrapperStyle={{ fontSize: "12px" }} />
                <Bar dataKey="accuracy" fill="#2563eb" name="Accuracy %" />
                <Bar dataKey="f1_macro" fill="#4f46e5" name="Macro F1 %" />
                <Bar dataKey="f1_weighted" fill="#059669" name="Weighted F1 %" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-card p-5 overflow-x-auto">
          <h3 className="text-sm font-bold text-slate-900 mb-3">Evaluation Comparison Table</h3>
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500 uppercase">
                <th className="py-2 pr-3">Model</th>
                <th className="py-2 pr-3">Accuracy</th>
                <th className="py-2 pr-3">Macro F1</th>
                <th className="py-2 pr-3">Weighted F1</th>
                <th className="py-2 pr-3">ROC-AUC</th>
                <th className="py-2">ms / 1k</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 font-mono tabular-nums">
              {comparisonRows.map((row) => (
                <tr key={row.model}>
                  <td className="py-2.5 pr-3 font-sans font-semibold text-slate-900">{row.model}</td>
                  <td className="py-2.5 pr-3 text-blue-700 font-semibold">{row.accuracy}%</td>
                  <td className="py-2.5 pr-3 text-indigo-700 font-semibold">{row.f1_macro}%</td>
                  <td className="py-2.5 pr-3 text-emerald-700 font-semibold">{row.f1_weighted}%</td>
                  <td className="py-2.5 pr-3 text-slate-700">{row.roc_auc ? `${row.roc_auc}%` : "N/A"}</td>
                  <td className="py-2.5 text-slate-500">{row.inference_ms_per_1k}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Per-Class Classification Report & Interactive Confusion Matrix */}
      {classes.length > 0 && (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
          <div className="soc-card p-5 overflow-x-auto">
            <h3 className="text-sm font-bold text-slate-900 mb-3">Per-Class Classification Report</h3>
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500 uppercase">
                  <th className="py-2 pr-3">Traffic Class</th>
                  <th className="py-2 pr-3">Precision</th>
                  <th className="py-2 pr-3">Recall</th>
                  <th className="py-2 pr-3">F1-Score</th>
                  <th className="py-2">Support</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 font-mono tabular-nums">
                {classes.map((cname) => {
                  const row = report[cname] || {};
                  return (
                    <tr key={cname}>
                      <td className="py-2 pr-3 font-sans font-semibold text-slate-900">{cname}</td>
                      <td className="py-2 pr-3 text-blue-700">{((row.precision || 0) * 100).toFixed(2)}%</td>
                      <td className="py-2 pr-3 text-emerald-700">{((row.recall || 0) * 100).toFixed(2)}%</td>
                      <td className="py-2 pr-3 text-indigo-700">{((row["f1-score"] || 0) * 100).toFixed(2)}%</td>
                      <td className="py-2 text-slate-500">{Math.round(row.support || 0).toLocaleString()}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {cm.length > 0 && (
            <div className="soc-card p-5 overflow-x-auto">
              <h3 className="text-sm font-bold text-slate-900 mb-3">Confusion Matrix (Test Counts)</h3>
              <table className="w-full text-[11px] font-mono tabular-nums border-collapse">
                <thead>
                  <tr>
                    <th className="p-1.5 text-left text-slate-500">True \ Pred</th>
                    {classes.map((c) => (
                      <th key={c} className="p-1.5 text-right text-slate-500 truncate max-w-[68px]" title={c}>
                        {c.slice(0, 7)}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {cm.map((row, rIdx) => {
                    const rowSum = row.reduce((a, b) => a + b, 0) || 1;
                    return (
                      <tr key={classes[rIdx] || rIdx} className="border-t border-slate-100">
                        <td className="p-1.5 font-sans font-semibold text-slate-800 whitespace-nowrap">
                          {classes[rIdx]}
                        </td>
                        {row.map((val, cIdx) => {
                          const ratio = val / rowSum;
                          const isDiag = rIdx === cIdx;
                          return (
                            <td
                              key={cIdx}
                              title={`${classes[rIdx]} → ${classes[cIdx]}: ${val.toLocaleString()} (${(ratio * 100).toFixed(1)}%)`}
                              className={`p-1.5 text-right rounded-sm ${
                                isDiag
                                  ? "text-blue-900 font-bold"
                                  : val > 0
                                  ? "text-rose-700 font-medium"
                                  : "text-slate-300"
                              }`}
                              style={{
                                backgroundColor: isDiag
                                  ? `rgba(37, 99, 235, ${0.08 + ratio * 0.25})`
                                  : val > 0
                                  ? `rgba(225, 29, 72, ${Math.min(0.18, ratio * 0.4)})`
                                  : "transparent",
                              }}
                            >
                              {val.toLocaleString()}
                            </td>
                          );
                        })}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* ANN Architecture & Training Config */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="soc-card p-5 lg:col-span-2 overflow-x-auto">
          <h3 className="text-sm font-bold text-slate-900 mb-3">TensorFlow / Keras ANN Layer Architecture</h3>
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500 uppercase">
                <th className="py-2 pr-3">Layer</th>
                <th className="py-2 pr-3">Type</th>
                <th className="py-2 pr-3">Units / Rate</th>
                <th className="py-2 pr-3">Activation</th>
                <th className="py-2 pr-3">Output Shape</th>
                <th className="py-2">Params</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 font-mono">
              {(meta.architecture || []).map((layer) => (
                <tr key={layer.name}>
                  <td className="py-2 pr-3 font-semibold text-slate-800">{layer.name}</td>
                  <td className="py-2 pr-3 text-blue-700">{layer.type}</td>
                  <td className="py-2 pr-3 text-slate-700">{layer.units ?? layer.rate ?? "-"}</td>
                  <td className="py-2 pr-3 text-indigo-700">{layer.activation || "-"}</td>
                  <td className="py-2 pr-3 text-slate-500">{layer.output_shape}</td>
                  <td className="py-2 text-slate-700">{layer.params?.toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="soc-card p-5 space-y-2.5 text-xs">
          <h3 className="text-sm font-bold text-slate-900 mb-2">Training Configuration</h3>
          {Object.entries(meta.training_config || {}).map(([k, v]) => (
            <div key={k} className="flex justify-between border-b border-slate-100 pb-1.5">
              <span className="text-slate-500">{k}</span>
              <span className="font-mono font-medium text-slate-800">{String(v)}</span>
            </div>
          ))}
        </div>
      </div>

      {/* Diagnostic PNG Plots */}
      <div className="space-y-3">
        <h2 className="text-lg font-bold text-slate-900">
          Evaluation & Diagnostic Plots (Click any chart to expand)
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          {EVAL_PLOTS.map((p) => {
            const url = artifactUrl("plots", p.file);
            return (
              <div
                key={p.file}
                onClick={() => setLightbox({ src: url, title: p.title })}
                className="soc-card-interactive p-4 cursor-pointer group"
              >
                <div className="flex items-center justify-between mb-3">
                  <h3 className="text-xs font-bold uppercase tracking-wider text-slate-700">{p.title}</h3>
                  <Maximize2 className="w-3.5 h-3.5 text-slate-400 group-hover:text-blue-600 transition" />
                </div>
                <img
                  src={url}
                  alt={p.title}
                  className="w-full rounded-lg border border-slate-200 bg-white"
                  loading="lazy"
                />
              </div>
            );
          })}
        </div>
      </div>

      <ImageLightbox src={lightbox?.src} title={lightbox?.title} onClose={() => setLightbox(null)} />
    </div>
  );
}
