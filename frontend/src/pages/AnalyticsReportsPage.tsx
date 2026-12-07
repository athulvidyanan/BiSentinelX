import React, { useEffect, useState } from "react";
import { Download, FileSpreadsheet, FileText } from "lucide-react";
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
import { RiskScoreMeter } from "../components/Badge";
import { apiFetch, downloadReportFile } from "../lib/api";
import { AnalyticsSeries } from "../types";

interface AnalyticsReportsPageProps {
  mode: "analytics" | "reports";
  analytics: AnalyticsSeries | null;
  onRefreshAnalytics: (hours: number) => void;
  onUnauthorized: () => void;
}

export function AnalyticsReportsPage({
  mode,
  analytics,
  onRefreshAnalytics,
  onUnauthorized,
}: AnalyticsReportsPageProps) {
  const [hours, setHours] = useState(24);
  const [startDate, setStartDate] = useState("");
  const [endDate, setEndDate] = useState("");
  const [preview, setPreview] = useState<Record<string, unknown> | null>(null);
  const [exportErr, setExportErr] = useState<string | null>(null);

  async function loadPreview() {
    const params = new URLSearchParams();
    if (startDate) params.set("start_date", new Date(startDate).toISOString());
    if (endDate) params.set("end_date", new Date(endDate).toISOString());
    const data = await apiFetch<Record<string, unknown>>(
      `/api/reports/preview?${params.toString()}`,
      {},
      onUnauthorized
    );
    setPreview(data);
  }

  useEffect(() => {
    if (mode === "reports") {
      loadPreview().catch(() => {});
    }
  }, [mode]);

  async function handleExport(type: "pdf" | "csv") {
    setExportErr(null);
    const params = new URLSearchParams();
    if (startDate) params.set("start_date", new Date(startDate).toISOString());
    if (endDate) params.set("end_date", new Date(endDate).toISOString());
    try {
      await downloadReportFile(
        `/api/reports/export/${type}?${params.toString()}`,
        `sentinelx-audit-report.${type}`
      );
    } catch (err) {
      setExportErr(err instanceof Error ? err.message : "Failed to download report.");
    }
  }

  if (mode === "reports") {
    return (
      <div className="space-y-6">
        <div>
          <h2 className="text-xl font-bold text-white">Audit Reports &amp; Compliance Exports</h2>
          <p className="text-sm text-slate-400">
            Generate timestamped PDF and CSV security audit reports scoped to any reporting window.
          </p>
        </div>

        <div className="soc-panel rounded-xl p-5 space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 items-end">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Period Start (Optional)</label>
              <input
                type="datetime-local"
                value={startDate}
                onChange={(e) => setStartDate(e.target.value)}
                className="w-full bg-[#060b14] border border-slate-700 rounded-lg px-3 py-2 text-xs text-white"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Period End (Optional)</label>
              <input
                type="datetime-local"
                value={endDate}
                onChange={(e) => setEndDate(e.target.value)}
                className="w-full bg-[#060b14] border border-slate-700 rounded-lg px-3 py-2 text-xs text-white"
              />
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                onClick={() => loadPreview()}
                className="px-3.5 py-2 rounded-lg text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
              >
                Refresh Preview
              </button>
              <button
                onClick={() => handleExport("pdf")}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950"
              >
                <FileText className="w-3.5 h-3.5" />
                Export PDF
              </button>
              <button
                onClick={() => handleExport("csv")}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-300 border border-emerald-500/40"
              >
                <FileSpreadsheet className="w-3.5 h-3.5" />
                Export CSV
              </button>
            </div>
          </div>

          {exportErr && (
            <div className="text-xs text-red-400 bg-red-500/10 border border-red-500/30 rounded-lg p-3">
              {exportErr}
            </div>
          )}

          {preview && (
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 pt-3 border-t border-slate-800">
              <div className="bg-[#060b14] rounded-lg p-3 border border-slate-800">
                <div className="text-[11px] text-slate-400">Events in Scope</div>
                <div className="text-xl font-bold font-mono text-white mt-1">{String(preview.total_events)}</div>
              </div>
              <div className="bg-[#060b14] rounded-lg p-3 border border-slate-800">
                <div className="text-[11px] text-slate-400">Alerts Generated</div>
                <div className="text-xl font-bold font-mono text-cyan-300 mt-1">{String(preview.total_alerts)}</div>
              </div>
              <div className="bg-[#060b14] rounded-lg p-3 border border-slate-800">
                <div className="text-[11px] text-slate-400">Critical Alerts</div>
                <div className="text-xl font-bold font-mono text-red-400 mt-1">{String(preview.critical_alerts)}</div>
              </div>
              <div className="bg-[#060b14] rounded-lg p-3 border border-slate-800">
                <div className="text-[11px] text-slate-400">Total Incidents</div>
                <div className="text-xl font-bold font-mono text-orange-300 mt-1">{String(preview.total_incidents)}</div>
              </div>
              <div className="bg-[#060b14] rounded-lg p-3 border border-slate-800">
                <div className="text-[11px] text-slate-400">Resolved</div>
                <div className="text-xl font-bold font-mono text-emerald-400 mt-1">
                  {String(preview.resolved_incidents)}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white">Security Analytics</h2>
          <p className="text-sm text-slate-400">
            Attack category breakdown, targeted accounts, database activity, and MTTR trends.
          </p>
        </div>
        <select
          value={hours}
          onChange={(e) => {
            const val = Number(e.target.value);
            setHours(val);
            onRefreshAnalytics(val);
          }}
          className="bg-[#0b1322] border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-200"
        >
          <option value={6}>Last 6 Hours</option>
          <option value={24}>Last 24 Hours</option>
          <option value={168}>Last 7 Days</option>
          <option value={720}>Last 30 Days</option>
        </select>
      </div>

      {/* Resolution SLA Summary */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="soc-panel rounded-xl p-4">
          <div className="text-xs text-slate-400 uppercase">Resolved Count</div>
          <div className="text-2xl font-bold font-mono text-emerald-400 mt-1">
            {analytics?.resolution_time_stats.resolved_count ?? 0}
          </div>
        </div>
        <div className="soc-panel rounded-xl p-4">
          <div className="text-xs text-slate-400 uppercase">Avg Resolution Time</div>
          <div className="text-2xl font-bold font-mono text-cyan-300 mt-1">
            {analytics?.resolution_time_stats.avg_minutes ?? 0} min
          </div>
        </div>
        <div className="soc-panel rounded-xl p-4">
          <div className="text-xs text-slate-400 uppercase">Fastest Resolution</div>
          <div className="text-2xl font-bold font-mono text-white mt-1">
            {analytics?.resolution_time_stats.min_minutes ?? 0} min
          </div>
        </div>
        <div className="soc-panel rounded-xl p-4">
          <div className="text-xs text-slate-400 uppercase">Max Resolution Time</div>
          <div className="text-2xl font-bold font-mono text-orange-300 mt-1">
            {analytics?.resolution_time_stats.max_minutes ?? 0} min
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="soc-panel rounded-xl p-5">
          <h3 className="text-sm font-semibold text-white mb-4">Attack &amp; Event Category Distribution</h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={analytics?.category_distribution || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="category" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} />
                <Tooltip contentStyle={{ backgroundColor: "#0b1322", borderColor: "#1e2e4a", borderRadius: 8 }} />
                <Bar dataKey="count" name="Events" fill="#06b6d4" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-panel rounded-xl p-5">
          <h3 className="text-sm font-semibold text-white mb-4">Incident Resolution Trends</h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={analytics?.incident_resolution_trends || []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="date" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} />
                <Tooltip contentStyle={{ backgroundColor: "#0b1322", borderColor: "#1e2e4a", borderRadius: 8 }} />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Line type="monotone" dataKey="opened" name="Opened" stroke="#f97316" strokeWidth={2} />
                <Line type="monotone" dataKey="resolved" name="Resolved" stroke="#22c55e" strokeWidth={2} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="soc-panel rounded-xl p-5">
          <h3 className="text-sm font-semibold text-white mb-3">Most Targeted User Accounts</h3>
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 uppercase">
                <th className="py-2">Username</th>
                <th className="py-2">Total Events</th>
                <th className="py-2">Risk Events</th>
                <th className="py-2">Peak Risk</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {(analytics?.targeted_users || []).map((u) => (
                <tr key={u.username}>
                  <td className="py-2.5 font-mono text-cyan-300">{u.username}</td>
                  <td className="py-2.5 text-slate-200">{u.events}</td>
                  <td className="py-2.5 text-orange-400 font-semibold">{u.risk_events}</td>
                  <td className="py-2.5">
                    <RiskScoreMeter score={u.max_risk} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="soc-panel rounded-xl p-5">
          <h3 className="text-sm font-semibold text-white mb-3">Database Activity &amp; Export Analysis</h3>
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 uppercase">
                <th className="py-2">Table / Store</th>
                <th className="py-2">Queries</th>
                <th className="py-2">Violations</th>
                <th className="py-2">Volume (MB)</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {(analytics?.database_activity || []).map((d) => (
                <tr key={d.target}>
                  <td className="py-2.5 font-mono text-cyan-300">{d.target}</td>
                  <td className="py-2.5 text-slate-200">{d.queries}</td>
                  <td className="py-2.5 text-red-400 font-semibold">{d.violations}</td>
                  <td className="py-2.5 font-mono text-slate-300">{d.mb_transferred} MB</td>
                </tr>
              ))}
              {(!analytics?.database_activity || analytics.database_activity.length === 0) && (
                <tr>
                  <td colSpan={4} className="py-6 text-center text-slate-500">
                    No database activity recorded yet.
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
