import React, { useEffect, useState } from "react";
import { CheckCircle2, Eye, MessageSquare, Search, ShieldAlert, X } from "lucide-react";
import { RiskScoreMeter, SeverityBadge, SimulatedTag, StatusBadge } from "../components/Badge";
import { apiFetch } from "../lib/api";
import { AlertDetail, AlertItem } from "../types";

interface AlertsPageProps {
  alerts: AlertItem[];
  canOperate: boolean;
  onRefresh: () => void;
  onUnauthorized: () => void;
}

export function AlertsPage({ alerts, canOperate, onRefresh, onUnauthorized }: AlertsPageProps) {
  const [statusFilter, setStatusFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [selected, setSelected] = useState<AlertDetail | null>(null);
  const [commentText, setCommentText] = useState("");
  const [busyId, setBusyId] = useState<number | null>(null);

  const filtered = alerts.filter((a) => {
    if (statusFilter && a.status !== statusFilter) return false;
    if (severityFilter && a.severity.toLowerCase() !== severityFilter) return false;
    return true;
  });

  async function openDetail(id: number) {
    try {
      const detail = await apiFetch<AlertDetail>(`/api/alerts/${id}`, {}, onUnauthorized);
      setSelected(detail);
    } catch {
      // ignore
    }
  }

  async function triggerTransition(id: number, action: "acknowledge" | "investigate" | "resolve") {
    setBusyId(id);
    try {
      await apiFetch(`/api/alerts/${id}/${action}`, { method: "POST" }, onUnauthorized);
      onRefresh();
      if (selected && selected.id === id) {
        await openDetail(id);
      }
    } finally {
      setBusyId(null);
    }
  }

  async function submitComment(e: React.FormEvent) {
    e.preventDefault();
    if (!selected || !commentText.trim()) return;
    await apiFetch(
      `/api/alerts/${selected.id}/comments`,
      {
        method: "POST",
        body: JSON.stringify({ content: commentText.trim(), note_type: "comment" }),
      },
      onUnauthorized
    );
    setCommentText("");
    await openDetail(selected.id);
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white">Real-Time Alerts Console</h2>
          <p className="text-sm text-slate-400">
            Live SIEM alerts pushed over WebSocket with explainable triggers and triage actions.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="bg-[#0b1322] border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-200"
          >
            <option value="">All Statuses</option>
            <option value="New">New</option>
            <option value="Acknowledged">Acknowledged</option>
            <option value="Investigating">Investigating</option>
            <option value="Resolved">Resolved</option>
          </select>
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="bg-[#0b1322] border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-200"
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>
      </div>

      <div className="soc-panel rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/80 border-b border-slate-800 text-slate-400 uppercase tracking-wider">
              <tr>
                <th className="py-2.5 px-3">Alert / Rule</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3">Risk</th>
                <th className="py-2.5 px-3">Source IP</th>
                <th className="py-2.5 px-3">User</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 px-3">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {filtered.map((alert) => (
                <tr key={alert.id} className="hover:bg-slate-800/30">
                  <td className="py-2.5 px-3 max-w-[240px]">
                    <div className="flex items-center gap-1.5 font-semibold text-white">
                      <span className="truncate">{alert.title}</span>
                      <SimulatedTag isSimulated={alert.is_simulated} />
                    </div>
                    <div className="text-[11px] text-slate-400 mt-0.5 truncate">{alert.description}</div>
                    <div className="text-[10px] font-mono text-slate-500 mt-0.5">
                      {alert.alert_uid} &bull; {new Date(alert.created_at).toLocaleString()}
                    </div>
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <SeverityBadge severity={alert.severity} />
                  </td>
                  <td className="py-2.5 px-3">
                    <RiskScoreMeter score={alert.risk_score} />
                  </td>
                  <td className="py-2.5 px-3 font-mono text-cyan-300 whitespace-nowrap">{alert.source_ip || "-"}</td>
                  <td className="py-2.5 px-3 text-slate-300 whitespace-nowrap">{alert.username || "-"}</td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <StatusBadge status={alert.status} />
                  </td>
                  <td className="py-2.5 px-3">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <button
                        onClick={() => openDetail(alert.id)}
                        className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 inline-flex items-center gap-1"
                      >
                        <Eye className="w-3 h-3" />
                        Inspect
                      </button>
                      {canOperate && alert.status === "New" && (
                        <button
                          disabled={busyId === alert.id}
                          onClick={() => triggerTransition(alert.id, "acknowledge")}
                          className="px-2 py-1 rounded bg-yellow-500/15 hover:bg-yellow-500/25 text-yellow-300 border border-yellow-500/30"
                        >
                          Ack
                        </button>
                      )}
                      {canOperate && alert.status !== "Investigating" && alert.status !== "Resolved" && (
                        <button
                          disabled={busyId === alert.id}
                          onClick={() => triggerTransition(alert.id, "investigate")}
                          className="px-2 py-1 rounded bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/30"
                        >
                          Investigate
                        </button>
                      )}
                      {canOperate && alert.status !== "Resolved" && (
                        <button
                          disabled={busyId === alert.id}
                          onClick={() => triggerTransition(alert.id, "resolve")}
                          className="px-2 py-1 rounded bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/30 inline-flex items-center gap-1"
                        >
                          <CheckCircle2 className="w-3 h-3" />
                          Resolve
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-500">
                    No alerts match the selected filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Alert Investigation Modal */}
      {selected && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="soc-panel rounded-2xl max-w-3xl w-full p-6 border border-cyan-500/30 max-h-[90vh] overflow-y-auto space-y-5">
            <div className="flex items-start justify-between gap-4">
              <div>
                <div className="flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-red-400" />
                  <span className="font-mono text-xs text-cyan-400">{selected.alert_uid}</span>
                  <SeverityBadge severity={selected.severity} />
                  <StatusBadge status={selected.status} />
                  <SimulatedTag isSimulated={selected.is_simulated} />
                </div>
                <h3 className="text-lg font-bold text-white mt-1">{selected.title}</h3>
              </div>
              <button onClick={() => setSelected(null)} className="text-slate-400 hover:text-white">
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs bg-[#060b14] p-3.5 rounded-xl border border-slate-800">
              <div>
                <div className="text-slate-500">Source IP</div>
                <div className="font-mono text-white mt-0.5">{selected.source_ip || "-"}</div>
              </div>
              <div>
                <div className="text-slate-500">Target User</div>
                <div className="text-white mt-0.5">{selected.username || "-"}</div>
              </div>
              <div>
                <div className="text-slate-500">Target Resource</div>
                <div className="text-white mt-0.5">{selected.target_resource || "-"}</div>
              </div>
              <div>
                <div className="text-slate-500">Risk Score</div>
                <div className="mt-1">
                  <RiskScoreMeter score={selected.risk_score} />
                </div>
              </div>
            </div>

            <div>
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                Why This Was Flagged (Explainable Risk Engine)
              </h4>
              <ul className="space-y-1.5">
                {selected.reasons.map((r, i) => (
                  <li key={i} className="text-xs bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-slate-200">
                    {r}
                  </li>
                ))}
              </ul>
            </div>

            <div>
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                Related Logs ({selected.related_events.length})
              </h4>
              <div className="max-h-44 overflow-y-auto border border-slate-800 rounded-lg divide-y divide-slate-800/70 bg-[#060b14]">
                {selected.related_events.map((ev) => (
                  <div key={ev.id} className="px-3 py-2 text-xs flex items-center justify-between gap-3">
                    <span className="truncate text-slate-300">{ev.message}</span>
                    <span className="font-mono text-[11px] text-slate-500 shrink-0">
                      {new Date(ev.timestamp).toISOString().slice(11, 19)} UTC
                    </span>
                  </div>
                ))}
              </div>
            </div>

            <div>
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2 flex items-center gap-1.5">
                <MessageSquare className="w-3.5 h-3.5" />
                Analyst Comments &amp; Audit History
              </h4>
              {canOperate && (
                <form onSubmit={submitComment} className="flex gap-2 mb-3">
                  <input
                    type="text"
                    value={commentText}
                    onChange={(e) => setCommentText(e.target.value)}
                    placeholder="Add triage comment or containment finding..."
                    className="flex-1 bg-[#060b14] border border-slate-700 rounded-lg px-3 py-2 text-xs text-white"
                  />
                  <button
                    type="submit"
                    className="px-3.5 py-2 rounded-lg text-xs font-semibold bg-cyan-500 text-slate-950 hover:bg-cyan-400"
                  >
                    Add Note
                  </button>
                </form>
              )}
              <div className="space-y-2 max-h-40 overflow-y-auto">
                {selected.notes.map((n) => (
                  <div key={n.id} className="bg-slate-900/70 border border-slate-800 rounded-lg p-2.5 text-xs">
                    <div className="flex items-center justify-between text-[11px] text-slate-400 mb-1">
                      <span className="font-semibold text-cyan-300">
                        {n.author_email} ({n.author_role})
                      </span>
                      <span>{new Date(n.created_at).toLocaleString()}</span>
                    </div>
                    <p className="text-slate-200">{n.content}</p>
                  </div>
                ))}
                {selected.notes.length === 0 && (
                  <p className="text-xs text-slate-500">No comments recorded for this alert yet.</p>
                )}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
