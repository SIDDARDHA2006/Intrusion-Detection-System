import React from "react";

const LEVEL_STYLES = {
  BENIGN: "bg-emerald-50 text-emerald-700 border-emerald-200",
  "LOW RISK": "bg-sky-50 text-sky-700 border-sky-200",
  "MEDIUM RISK": "bg-amber-50 text-amber-700 border-amber-200",
  "HIGH RISK": "bg-orange-50 text-orange-700 border-orange-200",
  CRITICAL: "bg-rose-50 text-rose-700 border-rose-200",
};

export function RiskBadge({ level }) {
  const cls = LEVEL_STYLES[level] || "bg-slate-100 text-slate-700 border-slate-200";
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[11px] font-semibold border ${cls}`}>
      {level}
    </span>
  );
}

export function ClassificationBadge({ classification }) {
  const isMalicious = classification === "MALICIOUS";
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-md text-[11px] font-semibold border ${
        isMalicious
          ? "bg-rose-50 text-rose-700 border-rose-200"
          : "bg-emerald-50 text-emerald-700 border-emerald-200"
      }`}
    >
      <span className={`w-1.5 h-1.5 rounded-full ${isMalicious ? "bg-rose-500" : "bg-emerald-500"}`} />
      {classification}
    </span>
  );
}
