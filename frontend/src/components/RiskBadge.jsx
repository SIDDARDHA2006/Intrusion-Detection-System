import React from "react";

const LEVEL_STYLES = {
  BENIGN: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  "LOW RISK": "bg-cyan-500/15 text-cyan-300 border-cyan-500/30",
  "MEDIUM RISK": "bg-amber-500/15 text-amber-300 border-amber-500/30",
  "HIGH RISK": "bg-orange-500/15 text-orange-300 border-orange-500/30",
  CRITICAL: "bg-rose-500/15 text-rose-300 border-rose-500/40",
};

export function RiskBadge({ level }) {
  const cls = LEVEL_STYLES[level] || "bg-slate-700/40 text-slate-300 border-slate-600";
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium border ${cls}`}>
      {level}
    </span>
  );
}

export function ClassificationBadge({ classification }) {
  const isMalicious = classification === "MALICIOUS";
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-md text-xs font-semibold border ${
        isMalicious
          ? "bg-rose-500/15 text-rose-300 border-rose-500/30"
          : "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
      }`}
    >
      <span className={`w-1.5 h-1.5 rounded-full ${isMalicious ? "bg-rose-400" : "bg-emerald-400"}`} />
      {classification}
    </span>
  );
}
