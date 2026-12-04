import React, { useEffect, useState } from "react";
import { BarChart3, BrainCircuit, Maximize2 } from "lucide-react";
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

const EDA_CHARTS = [
  { file: "benign_vs_malicious.png", title: "Benign vs Malicious Traffic" },
  { file: "attack_category_distribution.png", title: "Attack Category Distribution" },
  { file: "class_imbalance.png", title: "Class Imbalance (Log Scale)" },
  { file: "missing_infinite_analysis.png", title: "Missing & Infinite Value Audit" },
  { file: "important_features.png", title: "Top 15 Network Traffic Features (ANOVA)" },
  { file: "correlation_heatmap.png", title: "Top Feature Correlation Matrix" },
  { file: "feature_distributions.png", title: "Key Feature Distributions (Log1p)" },
  { file: "train_val_test_distribution.png", title: "Train / Val / Test Split Verification" },
];

export function AttackAnalyticsPage() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [lightbox, setLightbox] = useState(null);

  useEffect(() => {
    api
      .get("/analytics/attacks")
      .then((res) => setData(res.data))
      .catch((err) => setError(extractApiError(err, "Failed to load attack analytics")))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <div className="py-20 text-center text-sm text-blue-600 font-medium">Loading attack analytics...</div>;
  if (error) return <div className="soc-card p-6 text-rose-700 border-rose-200">{error}</div>;

  const eda = data?.dataset_eda || {};
  const shapTop = (data?.shap_global?.global_importance || []).slice(0, 12);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-900 flex items-center gap-2.5">
          <BarChart3 className="w-6 h-6 text-blue-600" />
          Attack Analytics & Dataset EDA
        </h1>
        <p className="text-sm text-slate-500 mt-0.5">
          Runtime detection analytics from PostgreSQL alongside authentic CICIDS2017 Exploratory Data Analysis
        </p>
      </div>

      {/* Runtime Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="soc-card p-5">
          <h3 className="text-sm font-bold text-slate-900 mb-4">Runtime Attack Category Frequency</h3>
          {data?.category_breakdown?.length > 0 ? (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.category_breakdown}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis dataKey="category" tick={{ fill: "#64748b", fontSize: 11 }} />
                  <YAxis tick={{ fill: "#64748b", fontSize: 11 }} />
                  <Tooltip contentStyle={{ backgroundColor: "#ffffff", borderColor: "#cbd5e1", fontSize: 12 }} />
                  <Bar dataKey="count" fill="#2563eb" radius={[4, 4, 0, 0]} name="Flows" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-64 flex items-center justify-center text-sm text-slate-400">
              No runtime predictions stored yet. Run a CSV analysis or simulated stream.
            </div>
          )}
        </div>

        <div className="soc-card p-5">
          <h3 className="text-sm font-bold text-slate-900 mb-4">Detection Trend Over Time</h3>
          {data?.threat_trends?.length > 0 ? (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={data.threat_trends}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                  <XAxis dataKey="time" tick={{ fill: "#64748b", fontSize: 10 }} />
                  <YAxis tick={{ fill: "#64748b", fontSize: 11 }} />
                  <Tooltip contentStyle={{ backgroundColor: "#ffffff", borderColor: "#cbd5e1", fontSize: 12 }} />
                  <Legend wrapperStyle={{ fontSize: "12px" }} />
                  <Line type="monotone" dataKey="benign" stroke="#059669" strokeWidth={2} dot={false} name="Benign" />
                  <Line type="monotone" dataKey="malicious" stroke="#e11d48" strokeWidth={2} dot={false} name="Malicious" />
                </LineChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-64 flex items-center justify-center text-sm text-slate-400">
              No trend buckets recorded yet.
            </div>
          )}
        </div>
      </div>

      {/* Category Average Probability & Risk Table */}
      {data?.category_breakdown?.length > 0 && (
        <div className="soc-card p-5 overflow-x-auto">
          <h3 className="text-sm font-bold text-slate-900 mb-3">Detected Category Risk Summary</h3>
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500 uppercase">
                <th className="py-2 pr-4">Category</th>
                <th className="py-2 pr-4">Count</th>
                <th className="py-2 pr-4">Avg Attack Probability</th>
                <th className="py-2">Avg Risk Index (0–100)</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 font-mono tabular-nums">
              {data.category_breakdown.map((row) => (
                <tr key={row.category}>
                  <td className="py-2 pr-4 font-sans font-semibold text-slate-900">{row.category}</td>
                  <td className="py-2 pr-4 text-slate-700">{row.count}</td>
                  <td className="py-2 pr-4 font-semibold text-blue-700">
                    {(row.avg_attack_probability * 100).toFixed(2)}%
                  </td>
                  <td className="py-2 font-semibold text-amber-700">{row.avg_risk_score}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Global SHAP Feature Importance */}
      {shapTop.length > 0 && (
        <div className="soc-card p-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-3">
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <BrainCircuit className="w-4 h-4 text-indigo-600" />
              Global SHAP Feature Importance (Top 12 Network Traffic Indicators)
            </h3>
            <span className="text-[11px] text-slate-500">
              Statistical contribution to attack probability (not causal proof)
            </span>
          </div>
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={[...shapTop].reverse()} layout="vertical" margin={{ left: 30 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" />
                <XAxis type="number" tick={{ fill: "#64748b", fontSize: 11 }} />
                <YAxis type="category" dataKey="feature" width={190} tick={{ fill: "#334155", fontSize: 11 }} />
                <Tooltip contentStyle={{ backgroundColor: "#ffffff", borderColor: "#cbd5e1", fontSize: 12 }} />
                <Bar dataKey="mean_abs_shap" fill="#4f46e5" radius={[0, 4, 4, 0]} name="Mean |SHAP|" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}

      {/* CICIDS2017 EDA Visualizations */}
      <div className="space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <h2 className="text-lg font-bold text-slate-900">
            Dataset Exploratory Data Analysis (Click any chart to expand)
          </h2>
          {eda.cleaned_rows && (
            <span className="text-xs font-mono font-medium text-blue-700 bg-blue-50 border border-blue-200 px-3 py-1 rounded-full">
              Raw: {eda.raw_rows?.toLocaleString()} | Cleaned: {eda.cleaned_rows?.toLocaleString()} | Duplicates Removed:{" "}
              {eda.duplicate_rows_removed?.toLocaleString()}
            </span>
          )}
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          {EDA_CHARTS.map((c) => {
            const url = artifactUrl("eda", c.file);
            return (
              <div
                key={c.file}
                onClick={() => setLightbox({ src: url, title: c.title })}
                className="soc-card-interactive p-4 cursor-pointer group"
              >
                <div className="flex items-center justify-between mb-3">
                  <h3 className="text-xs font-bold uppercase tracking-wider text-slate-700">{c.title}</h3>
                  <Maximize2 className="w-3.5 h-3.5 text-slate-400 group-hover:text-blue-600 transition" />
                </div>
                <img
                  src={url}
                  alt={c.title}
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
