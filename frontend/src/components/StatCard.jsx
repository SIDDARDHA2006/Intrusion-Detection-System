import React from "react";

const ACCENT_MAP = {
  cyan: {
    icon: "text-cyan-400 bg-cyan-500/10 border-cyan-500/25",
    bar: "from-cyan-500/60 to-transparent",
  },
  emerald: {
    icon: "text-emerald-400 bg-emerald-500/10 border-emerald-500/25",
    bar: "from-emerald-500/60 to-transparent",
  },
  rose: {
    icon: "text-rose-400 bg-rose-500/10 border-rose-500/25",
    bar: "from-rose-500/60 to-transparent",
  },
  violet: {
    icon: "text-violet-400 bg-violet-500/10 border-violet-500/25",
    bar: "from-violet-500/60 to-transparent",
  },
  amber: {
    icon: "text-amber-400 bg-amber-500/10 border-amber-500/25",
    bar: "from-amber-500/60 to-transparent",
  },
};

export function StatCard({ title, value, subtitle, icon: Icon, accent = "cyan" }) {
  const styles = ACCENT_MAP[accent] || ACCENT_MAP.cyan;
  return (
    <div className="soc-card-interactive p-5 relative overflow-hidden">
      <div className={`absolute top-0 left-0 right-0 h-[2px] bg-gradient-to-r ${styles.bar}`} />
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 truncate">
            {title}
          </p>
          <p className="text-2xl font-bold text-slate-50 mt-1.5 font-mono tabular-nums tracking-tight">
            {value}
          </p>
          {subtitle && <p className="text-xs text-slate-400 mt-1 truncate">{subtitle}</p>}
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
