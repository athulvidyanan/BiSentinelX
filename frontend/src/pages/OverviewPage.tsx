import React from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Database,
  Flame,
  Globe,
  Play,
  ShieldAlert,
  UserX,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { RiskScoreMeter, SeverityBadge, SimulatedTag, StatCard, StatusBadge } from "../components/Badge";
import { AlertItem, AnalyticsSeries, DashboardSummary, NavSection } from "../types";

interface OverviewPageProps {
  summary: DashboardSummary | null;
  analytics: AnalyticsSeries | null;
  alerts: AlertItem[];
  canOperate: boolean;
  onNavigate: (section: NavSection) => void;
  onRunSimulationAll: () => Promise<void>;
  simulating: boolean;
}

const SEVERITY_COLORS: Record<string, string> = {
  Critical: "#ef4444",
  High: "#f97316",
  Medium: "#eab308",
  Low: "#22c55e",
};

export function OverviewPage({
  summary,
  analytics,
  alerts,
  canOperate,
  onNavigate,
  onRunSimulationAll,
  simulating,
}: OverviewPageProps) {
  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white tracking-tight">Security Operations Overview</h2>
          <p className="text-sm text-slate-400">
            Live telemetry metrics, threat correlations, and active incident posture across monitored assets.
          </p>
        </div>
        {canOperate && (
          <div className="flex items-center gap-2">
            <button
              onClick={onRunSimulationAll}
              disabled={simulating}
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/40 disabled:opacity-60 transition-colors"
            >
              <Play className="w-3.5 h-3.5" />
              {simulating ? "Running Scenarios..." : "Run Demo Attack Suite (Simulated)"}
            </button>
          </div>
        )}
      </div>

      {/* 9 Live KPIs */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-4">
        <StatCard
          label="Total Security Events"
          value={summary?.total_security_events ?? 0}
          sublabel={`Mean Risk Score: ${summary?.mean_risk_score ?? 0}/100`}
          accent="cyan"
          icon={<Activity className="w-5 h-5" />}
        />
        <StatCard
          label="Active Incidents"
          value={summary?.active_incidents ?? 0}
          sublabel={`Total Incidents: ${summary?.total_incidents ?? 0}`}
          accent="orange"
          icon={<Flame className="w-5 h-5" />}
        />
        <StatCard
          label="Critical Alerts"
          value={summary?.critical_alerts ?? 0}
          sublabel="Unresolved critical severity"
          accent="red"
          icon={<ShieldAlert className="w-5 h-5" />}
        />
        <StatCard
          label="High-Risk Activities"
          value={summary?.high_risk_activities ?? 0}
          sublabel="Events scoring 70–100"
          accent="orange"
          icon={<AlertTriangle className="w-5 h-5" />}
        />
        <StatCard
          label="Failed Login Attempts"
          value={summary?.failed_login_attempts ?? 0}
          sublabel="Authentication failures & blocks"
          accent="yellow"
          icon={<UserX className="w-5 h-5" />}
        />
        <StatCard
          label="Suspicious IP Addresses"
          value={summary?.suspicious_ip_count ?? 0}
          sublabel="Distinct IPs scoring >= 40"
          accent="blue"
          icon={<Globe className="w-5 h-5" />}
        />
        <StatCard
          label="Database Access Violations"
          value={summary?.database_access_violations ?? 0}
          sublabel="Sensitive table & export alerts"
          accent="red"
          icon={<Database className="w-5 h-5" />}
        />
        <StatCard
          label="Resolved Incidents"
          value={summary?.resolved_incidents ?? 0}
          sublabel="Verified & closed investigations"
          accent="green"
          icon={<CheckCircle2 className="w-5 h-5" />}
        />
        <StatCard
          label="Simulated Events Tagged"
          value={summary?.simulated_events ?? 0}
          sublabel="Controlled demonstration telemetry"
          accent="cyan"
          icon={<Activity className="w-5 h-5" />}
        />
      </div>

      {/* Primary Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="soc-panel rounded-xl p-5 lg:col-span-2">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold text-white">Security Event Timeline</h3>
              <p className="text-xs text-slate-400">Hourly ingested volume vs high-risk &amp; critical detections</p>
            </div>
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={analytics?.event_timeline || []}>
                <defs>
                  <linearGradient id="totalGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#38bdf8" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#38bdf8" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="critGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#ef4444" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="#ef4444" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="time" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} />
                <Tooltip
                  contentStyle={{ backgroundColor: "#0b1322", borderColor: "#1e2e4a", borderRadius: 8, fontSize: 12 }}
                />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Area type="monotone" dataKey="total" name="Total Events" stroke="#38bdf8" fill="url(#totalGrad)" />
                <Area type="monotone" dataKey="high_risk" name="High Risk" stroke="#f97316" fillOpacity={0} />
                <Area type="monotone" dataKey="critical" name="Critical" stroke="#ef4444" fill="url(#critGrad)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-panel rounded-xl p-5">
          <h3 className="text-sm font-semibold text-white">Threat Severity Distribution</h3>
          <p className="text-xs text-slate-400 mb-4">Explainable risk classification breakdown</p>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={analytics?.severity_distribution || []}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={52}
                  outerRadius={82}
                  paddingAngle={4}
                >
                  {(analytics?.severity_distribution || []).map((entry) => (
                    <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name] || "#38bdf8"} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{ backgroundColor: "#0b1322", borderColor: "#1e2e4a", borderRadius: 8, fontSize: 12 }}
                />
                <Legend wrapperStyle={{ fontSize: 12 }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Secondary Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="soc-panel rounded-xl p-5">
          <h3 className="text-sm font-semibold text-white">Login Success vs Failure Comparison</h3>
          <p className="text-xs text-slate-400 mb-4">Authentication telemetry across monitored gateways</p>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={analytics?.login_comparison || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="time" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} />
                <Tooltip
                  contentStyle={{ backgroundColor: "#0b1322", borderColor: "#1e2e4a", borderRadius: 8, fontSize: 12 }}
                />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Bar dataKey="success" name="Success" fill="#22c55e" radius={[4, 4, 0, 0]} />
                <Bar dataKey="failure" name="Failure / Blocked" fill="#ef4444" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-panel rounded-xl p-5">
          <h3 className="text-sm font-semibold text-white">Top Suspicious IP Addresses</h3>
          <p className="text-xs text-slate-400 mb-3">Ranked by peak risk score and correlated alerts</p>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 uppercase tracking-wider">
                  <th className="py-2 pr-3">Source IP</th>
                  <th className="py-2 pr-3">Events</th>
                  <th className="py-2 pr-3">Rule Hits</th>
                  <th className="py-2">Peak Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {(analytics?.top_suspicious_ips || []).slice(0, 6).map((row) => (
                  <tr key={row.ip} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-3 font-mono text-cyan-300">{row.ip}</td>
                    <td className="py-2.5 pr-3 text-slate-200">{row.events}</td>
                    <td className="py-2.5 pr-3 text-orange-300 font-semibold">{row.alerts}</td>
                    <td className="py-2.5">
                      <RiskScoreMeter score={row.max_risk} />
                    </td>
                  </tr>
                ))}
                {(!analytics?.top_suspicious_ips || analytics.top_suspicious_ips.length === 0) && (
                  <tr>
                    <td colSpan={4} className="py-6 text-center text-slate-500">
                      No suspicious IP addresses recorded in the current window.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Live Alerts Feed */}
      <div className="soc-panel rounded-xl p-5">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-sm font-semibold text-white">Recent Real-Time Alerts</h3>
            <p className="text-xs text-slate-400">Automatically correlated via SIEM detection rules</p>
          </div>
          <button
            onClick={() => onNavigate("alerts")}
            className="text-xs font-semibold text-cyan-400 hover:text-cyan-300"
          >
            View All Alerts &rarr;
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 uppercase tracking-wider">
                <th className="py-2 pr-3">Alert</th>
                <th className="py-2 pr-3">Severity</th>
                <th className="py-2 pr-3">Source IP</th>
                <th className="py-2 pr-3">User</th>
                <th className="py-2 pr-3">Risk</th>
                <th className="py-2">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {alerts.slice(0, 6).map((a) => (
                <tr key={a.id} className="hover:bg-slate-800/30">
                  <td className="py-2.5 pr-3">
                    <div className="font-medium text-white flex items-center gap-2">
                      <span>{a.title}</span>
                      <SimulatedTag isSimulated={a.is_simulated} />
                    </div>
                    <div className="text-[11px] text-slate-400 truncate max-w-md">{a.description}</div>
                  </td>
                  <td className="py-2.5 pr-3">
                    <SeverityBadge severity={a.severity} />
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-slate-300">{a.source_ip || "-"}</td>
                  <td className="py-2.5 pr-3 text-slate-300">{a.username || "-"}</td>
                  <td className="py-2.5 pr-3">
                    <RiskScoreMeter score={a.risk_score} />
                  </td>
                  <td className="py-2.5">
                    <StatusBadge status={a.status} />
                  </td>
                </tr>
              ))}
              {alerts.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-6 text-center text-slate-500">
                    No alerts triggered yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
