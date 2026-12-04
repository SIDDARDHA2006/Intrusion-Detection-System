import React from "react";

const ACCENT_MAP = {
  cyan: {
    icon: "text-blue-600 bg-blue-50 border-blue-200/80",
    bar: "bg-blue-600",
  },
  emerald: {
    icon: "text-emerald-600 bg-emerald-50 border-emerald-200/80",
    bar: "bg-emerald-600",
  },
  rose: {
    icon: "text-rose-600 bg-rose-50 border-rose-200/80",
    bar: "bg-rose-600",
  },
  violet: {
    icon: "text-indigo-600 bg-indigo-50 border-indigo-200/80",
    bar: "bg-indigo-600",
  },
  amber: {
    icon: "text-amber-600 bg-amber-50 border-amber-200/80",
    bar: "bg-amber-500",
  },
};

export function StatCard({ title, value, subtitle, icon: Icon, accent = "cyan" }) {
  const styles = ACCENT_MAP[accent] || ACCENT_MAP.cyan;
  return (
    <div className="soc-card-interactive p-5 relative overflow-hidden">
      <div className={`absolute top-0 left-0 right-0 h-[3px] ${styles.bar}`} />
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 truncate">
            {title}
          </p>
          <p className="text-2xl font-bold text-slate-900 mt-1.5 font-mono tabular-nums tracking-tight">
            {value}
          </p>
          {subtitle && <p className="text-xs text-slate-500 mt-1 truncate">{subtitle}</p>}
        </div>
        {Icon && (
          <div className={`p-2.5 rounded-lg border shrink-0 ${styles.icon}`}>
            <Icon className="w-4 h-4" />
          </div>
        )}
      </div>
    </div>
  );
}
