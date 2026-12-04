import React, { useEffect, useState } from "react";
import { X, BrainCircuit, Info } from "lucide-react";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Cell,
  ReferenceLine,
} from "recharts";
import { api, extractApiError } from "../api/client";
import { ClassificationBadge, RiskBadge } from "./RiskBadge";

export function ShapDrawer({ detectionId, initialData, onClose }) {
  const [detail, setDetail] = useState(initialData || null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!detectionId) return;
    setLoading(true);
    setError("");
    api
      .get(`/detections/${detectionId}?explain=true`)
      .then((res) => setDetail(res.data))
      .catch((err) => setError(extractApiError(err, "Failed to load SHAP explanation")))
      .finally(() => setLoading(false));
  }, [detectionId]);

  if (!detectionId) return null;

  const contribs = detail?.shap_explanation?.top_contributions || [];
  const chartData = [...contribs].reverse().map((c) => ({
    feature: c.feature.length > 26 ? `${c.feature.slice(0, 24)}…` : c.feature,
    fullFeature: c.feature,
    shap_value: c.shap_value,
    feature_value: c.feature_value,
  }));

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-xs">
      <div className="w-full max-w-2xl bg-[#0b1120] border-l border-slate-800 h-full overflow-y-auto p-6 shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 pb-4">
          <div className="flex items-center gap-2.5">
            <BrainCircuit className="w-5 h-5 text-violet-400" />
            <div>
              <h2 className="text-lg font-semibold text-slate-100">
                Detection #{detectionId} — SHAP Explainability
              </h2>
              <p className="text-xs text-slate-400">
                Feature attribution analysis for Artificial Neural Network decision
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
            aria-label="Close drawer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {loading && (
          <div className="py-12 text-center text-sm text-cyan-300">
            Computing SHAP feature attributions...
          </div>
        )}
        {error && (
          <div className="mt-4 p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-sm text-rose-300">
            {error}
          </div>
        )}

        {detail && !loading && (
          <div className="mt-5 space-y-5">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <div className="soc-card p-3">
                <span className="text-[11px] uppercase text-slate-400">Classification</span>
                <div className="mt-1">
                  <ClassificationBadge classification={detail.traffic_classification} />
                </div>
              </div>
              <div className="soc-card p-3">
                <span className="text-[11px] uppercase text-slate-400">Category</span>
                <p className="text-sm font-semibold text-slate-100 mt-1">{detail.attack_category}</p>
              </div>
              <div className="soc-card p-3">
                <span className="text-[11px] uppercase text-slate-400">Attack Prob.</span>
                <p className="text-sm font-mono font-semibold text-cyan-300 mt-1">
                  {(detail.attack_probability * 100).toFixed(2)}%
                </p>
              </div>
              <div className="soc-card p-3">
                <span className="text-[11px] uppercase text-slate-400">Risk Tier</span>
                <div className="mt-1">
                  <RiskBadge level={detail.risk_level} />
                </div>
              </div>
            </div>

            <div className="p-3.5 rounded-lg bg-violet-500/10 border border-violet-500/25 flex items-start gap-2.5 text-xs text-slate-300">
              <Info className="w-4 h-4 text-violet-400 shrink-0 mt-0.5" />
              <span>
                Positive SHAP values (rose) pushed the ANN attack score upward; negative values (cyan) pushed toward
                BENIGN. Feature attributions quantify statistical model influence and are not causal proof.
              </span>
            </div>

            {chartData.length > 0 ? (
              <div className="soc-card p-4">
                <h3 className="text-sm font-semibold text-slate-200 mb-3">
                  Top Contributing Network Flow Features (SHAP Impact)
                </h3>
                <div className="h-72">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={chartData} layout="vertical" margin={{ left: 20, right: 20 }}>
                      <XAxis type="number" tick={{ fill: "#94a3b8", fontSize: 11 }} />
                      <YAxis
                        type="category"
                        dataKey="feature"
                        width={165}
                        tick={{ fill: "#cbd5e1", fontSize: 11 }}
                      />
                      <ReferenceLine x={0} stroke="#475569" />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "#0f172a",
                          borderColor: "#334155",
                          fontSize: "12px",
                        }}
                        formatter={(val) => [Number(val).toFixed(5), "SHAP Impact"]}
                      />
                      <Bar dataKey="shap_value" radius={[0, 4, 4, 0]}>
                        {chartData.map((entry, idx) => (
                          <Cell
                            key={idx}
                            fill={entry.shap_value >= 0 ? "#f43f5e" : "#06b6d4"}
                          />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            ) : (
              <div className="soc-card p-4 text-sm text-slate-400">
                SHAP attribution details are not available for this record.
              </div>
            )}

            <div className="soc-card p-4">
              <h3 className="text-sm font-semibold text-slate-200 mb-3">Class Probability Breakdown</h3>
              <div className="space-y-2">
                {Object.entries(detail.class_probabilities || {})
                  .sort((a, b) => b[1] - a[1])
                  .map(([cls, prob]) => (
                    <div key={cls} className="flex items-center gap-3 text-xs">
                      <span className="w-28 text-slate-300 truncate">{cls}</span>
                      <div className="flex-1 h-2 rounded-full bg-slate-800 overflow-hidden">
                        <div
                          className={`h-full ${cls === "BENIGN" ? "bg-emerald-500" : "bg-cyan-400"}`}
                          style={{ width: `${Math.min(100, prob * 100)}%` }}
                        />
                      </div>
                      <span className="w-16 text-right font-mono text-slate-300">
                        {(prob * 100).toFixed(2)}%
                      </span>
                    </div>
                  ))}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
