import React from "react";

export function SeverityBadge({ severity }: { severity: string }) {
  const s = severity.toLowerCase();
  const styles: Record<string, string> = {
    critical: "bg-red-500/15 text-red-400 border-red-500/40",
    high: "bg-orange-500/15 text-orange-400 border-orange-500/40",
    medium: "bg-yellow-500/15 text-yellow-300 border-yellow-500/40",
    low: "bg-emerald-500/15 text-emerald-400 border-emerald-500/40",
    info: "bg-sky-500/15 text-sky-400 border-sky-500/40",
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold uppercase tracking-wider border ${
        styles[s] || styles.info
      }`}
    >
      {severity}
    </span>
  );
}

export function StatusBadge({ status }: { status: string }) {
  const styles: Record<string, string> = {
    New: "bg-red-500/15 text-red-400 border-red-500/40",
    Acknowledged: "bg-yellow-500/15 text-yellow-300 border-yellow-500/40",
    Investigating: "bg-cyan-500/15 text-cyan-300 border-cyan-500/40",
    Resolved: "bg-emerald-500/15 text-emerald-400 border-emerald-500/40",
    Connected: "bg-emerald-500/15 text-emerald-400 border-emerald-500/40",
    "Not Connected": "bg-slate-700/50 text-slate-300 border-slate-600",
  };
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium border ${
        styles[status] || "bg-slate-700/50 text-slate-300 border-slate-600"
      }`}
    >
      {status}
    </span>
  );
}

export function SimulatedTag({ isSimulated }: { isSimulated: boolean }) {
  if (!isSimulated) return null;
  return (
    <span
      title="Synthetic telemetry generated for controlled demonstration"
      className="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-semibold uppercase tracking-wider bg-indigo-500/15 text-indigo-300 border border-indigo-400/30"
    >
      Simulated
    </span>
  );
}

export function RiskScoreMeter({ score }: { score: number }) {
  const color =
    score >= 90
      ? "bg-red-500 text-red-400"
      : score >= 70
      ? "bg-orange-500 text-orange-400"
      : score >= 40
      ? "bg-yellow-500 text-yellow-300"
      : "bg-emerald-500 text-emerald-400";
  const barColor = color.split(" ")[0];
  const textColor = color.split(" ")[1];

  return (
    <div className="flex items-center gap-2 min-w-[92px]">
      <div className="flex-1 h-1.5 bg-slate-800 rounded-full overflow-hidden">
        <div className={`h-full ${barColor} transition-all duration-300`} style={{ width: `${Math.min(100, score)}%` }} />
      </div>
      <span className={`font-mono text-xs font-bold ${textColor}`}>{score}</span>
    </div>
  );
}

export function StatCard({
  label,
  value,
  sublabel,
  accent = "cyan",
  icon,
}: {
  label: string;
  value: string | number;
  sublabel?: string;
  accent?: "cyan" | "red" | "orange" | "yellow" | "green" | "blue";
  icon: React.ReactNode;
}) {
  const borderMap: Record<string, string> = {
    cyan: "border-cyan-500/25 hover:border-cyan-400/50",
    red: "border-red-500/30 hover:border-red-400/60",
    orange: "border-orange-500/30 hover:border-orange-400/60",
    yellow: "border-yellow-500/25 hover:border-yellow-400/50",
    green: "border-emerald-500/30 hover:border-emerald-400/60",
    blue: "border-blue-500/25 hover:border-blue-400/50",
  };
  const iconBgMap: Record<string, string> = {
    cyan: "bg-cyan-500/10 text-cyan-400",
    red: "bg-red-500/10 text-red-400",
    orange: "bg-orange-500/10 text-orange-400",
    yellow: "bg-yellow-500/10 text-yellow-400",
    green: "bg-emerald-500/10 text-emerald-400",
    blue: "bg-blue-500/10 text-blue-400",
  };

  return (
    <div className={`soc-panel rounded-xl p-4 border transition-colors ${borderMap[accent]}`}>
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{label}</p>
          <p className="mt-1.5 text-2xl font-bold tracking-tight text-white font-mono">{value}</p>
          {sublabel && <p className="mt-1 text-xs text-slate-400">{sublabel}</p>}
        </div>
        <div className={`p-2.5 rounded-lg ${iconBgMap[accent]}`}>{icon}</div>
      </div>
    </div>
  );
}
