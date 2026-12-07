import React, { useEffect, useState } from "react";
import { CheckCircle2, ClipboardList, Flame, Search } from "lucide-react";
import { RiskScoreMeter, SeverityBadge, SimulatedTag, StatusBadge } from "../components/Badge";
import { apiFetch } from "../lib/api";
import { Incident, IncidentDetail, IncidentStatus } from "../types";

interface IncidentsPageProps {
  canOperate: boolean;
  onDataChanged: () => void;
  onUnauthorized: () => void;
}

const STATUSES: IncidentStatus[] = ["New", "Acknowledged", "Investigating", "Resolved"];

export function IncidentsPage({ canOperate, onDataChanged, onUnauthorized }: IncidentsPageProps) {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [selected, setSelected] = useState<IncidentDetail | null>(null);
  const [statusFilter, setStatusFilter] = useState("");
  const [noteInput, setNoteInput] = useState("");
  const [remediationInput, setRemediationInput] = useState("");
  const [newStatus, setNewStatus] = useState<IncidentStatus>("Investigating");
  const [feedback, setFeedback] = useState<string | null>(null);

  async function loadIncidents() {
    const params = new URLSearchParams();
    if (statusFilter) params.set("status", statusFilter);
    const list = await apiFetch<Incident[]>(`/api/incidents?${params.toString()}`, {}, onUnauthorized);
    setIncidents(list);
    if (!selected && list.length > 0) {
      await openIncident(list[0].id);
    }
  }

  async function openIncident(id: number) {
    const detail = await apiFetch<IncidentDetail>(`/api/incidents/${id}`, {}, onUnauthorized);
    setSelected(detail);
    setNewStatus(detail.status);
    setRemediationInput(detail.remediation_actions || "");
  }

  useEffect(() => {
    loadIncidents();
  }, [statusFilter]);

  async function handleStatusUpdate(e: React.FormEvent) {
    e.preventDefault();
    if (!selected) return;
    setFeedback(null);
    await apiFetch(
      `/api/incidents/${selected.id}/status`,
      {
        method: "PATCH",
        body: JSON.stringify({
          status: newStatus,
          remediation_actions: remediationInput || null,
          note: noteInput || null,
        }),
      },
      onUnauthorized
    );
    setNoteInput("");
    setFeedback(`Incident ${selected.incident_uid} updated to ${newStatus}.`);
    await loadIncidents();
    await openIncident(selected.id);
    onDataChanged();
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white">Incident Management &amp; Investigation</h2>
          <p className="text-sm text-slate-400">
            Correlated security incidents with associated event logs, notes, and remediation tracking.
          </p>
        </div>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="bg-[#0b1322] border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-200"
        >
          <option value="">All Incident Statuses</option>
          {STATUSES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
      </div>

      {feedback && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-300">
          {feedback}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Left: Incident Queue */}
        <div className="lg:col-span-5 soc-panel rounded-xl p-4 space-y-2.5 max-h-[75vh] overflow-y-auto">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 px-1">
            Incident Queue ({incidents.length})
          </h3>
          {incidents.map((inc) => {
            const active = selected?.id === inc.id;
            return (
              <button
                key={inc.id}
                onClick={() => openIncident(inc.id)}
                className={`w-full text-left p-3.5 rounded-xl border transition-all ${
                  active
                    ? "bg-cyan-500/10 border-cyan-400/50"
                    : "bg-[#060b14]/80 border-slate-800 hover:border-slate-700"
                }`}
              >
                <div className="flex items-center justify-between gap-2 mb-1.5">
                  <span className="font-mono text-[11px] text-cyan-400">{inc.incident_uid}</span>
                  <div className="flex items-center gap-1.5">
                    <SeverityBadge severity={inc.severity} />
                    <StatusBadge status={inc.status} />
                  </div>
                </div>
                <div className="text-sm font-semibold text-white flex items-center gap-2">
                  <span className="truncate">{inc.title}</span>
                  <SimulatedTag isSimulated={inc.is_simulated} />
                </div>
                <div className="mt-2 flex items-center justify-between text-[11px] text-slate-400">
                  <span className="font-mono">{inc.source_ip || "internal"}</span>
                  <span>User: {inc.affected_user || "-"}</span>
                </div>
              </button>
            );
          })}
          {incidents.length === 0 && (
            <div className="py-10 text-center text-xs text-slate-500">No incidents found.</div>
          )}
        </div>

        {/* Right: Active Investigation Workspace */}
        <div className="lg:col-span-7 soc-panel rounded-xl p-5 space-y-5">
          {selected ? (
            <>
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 pb-4">
                <div>
                  <div className="flex items-center gap-2">
                    <Flame className="w-4 h-4 text-orange-400" />
                    <span className="font-mono text-xs text-cyan-400">{selected.incident_uid}</span>
                    <SeverityBadge severity={selected.severity} />
                    <StatusBadge status={selected.status} />
                    <SimulatedTag isSimulated={selected.is_simulated} />
                  </div>
                  <h3 className="text-lg font-bold text-white mt-1">{selected.title}</h3>
                  <p className="text-xs text-slate-300 mt-1">{selected.summary}</p>
                </div>
                <div className="text-right">
                  <div className="text-[11px] text-slate-400 mb-1">Incident Risk Score</div>
                  <RiskScoreMeter score={selected.risk_score} />
                </div>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs bg-[#060b14] p-3.5 rounded-xl border border-slate-800">
                <div className="min-w-0">
                  <div className="text-slate-500">Source IP</div>
                  <div className="font-mono text-white mt-0.5 truncate">{selected.source_ip || "-"}</div>
                </div>
                <div className="min-w-0">
                  <div className="text-slate-500">Affected Account</div>
                  <div className="text-white mt-0.5 truncate">{selected.affected_user || "-"}</div>
                </div>
                <div className="min-w-0">
                  <div className="text-slate-500">Target Resource</div>
                  <div className="text-white mt-0.5 break-all" title={selected.target_resource || "-"}>
                    {selected.target_resource || "-"}
                  </div>
                </div>
                <div className="min-w-0">
                  <div className="text-slate-500">Category</div>
                  <div className="text-cyan-300 mt-0.5 uppercase truncate">{selected.category}</div>
                </div>
              </div>

              {selected.primary_event && (
                <div>
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
                    Original Triggering Event
                  </h4>
                  <div className="bg-[#060b14] border border-slate-800 rounded-lg p-3 text-xs space-y-1">
                    <div className="font-mono text-cyan-400">{selected.primary_event.event_uid}</div>
                    <div className="text-slate-200">{selected.primary_event.message}</div>
                    {selected.primary_event.query_text && (
                      <pre className="mt-2 p-2 rounded bg-slate-900 text-amber-300 font-mono overflow-x-auto">
                        {selected.primary_event.query_text}
                      </pre>
                    )}
                  </div>
                </div>
              )}

              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
                  Associated Telemetry Logs ({selected.associated_events.length})
                </h4>
                <div className="max-h-40 overflow-y-auto border border-slate-800 rounded-lg divide-y divide-slate-800/70 bg-[#060b14]">
                  {selected.associated_events.map((ev) => (
                    <div key={ev.id} className="px-3 py-2 text-xs flex items-center justify-between gap-2">
                      <span className="truncate text-slate-300">{ev.message}</span>
                      <span className="font-mono text-[11px] text-slate-500 shrink-0">
                        Score {ev.risk_score}
                      </span>
                    </div>
                  ))}
                </div>
              </div>

              {canOperate && (
                <form onSubmit={handleStatusUpdate} className="space-y-3 bg-[#060b14] p-4 rounded-xl border border-slate-800">
                  <div className="flex items-center gap-2 text-xs font-semibold text-white">
                    <ClipboardList className="w-4 h-4 text-cyan-400" />
                    Update Investigation Status &amp; Remediation
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">Incident Status</label>
                      <select
                        value={newStatus}
                        onChange={(e) => setNewStatus(e.target.value as IncidentStatus)}
                        className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs text-white"
                      >
                        {STATUSES.map((s) => (
                          <option key={s} value={s}>
                            {s}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">Investigation Note</label>
                      <input
                        type="text"
                        value={noteInput}
                        onChange={(e) => setNoteInput(e.target.value)}
                        placeholder="Summary of analyst findings..."
                        className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs text-white"
                      />
                    </div>
                  </div>
                  <div>
                    <label className="block text-[11px] text-slate-400 mb-1">Remediation Actions Taken</label>
                    <textarea
                      rows={2}
                      value={remediationInput}
                      onChange={(e) => setRemediationInput(e.target.value)}
                      placeholder="e.g., Blocked source IP on WAF, revoked temporary credentials, rotated DB secrets..."
                      className="w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs text-white"
                    />
                  </div>
                  <button
                    type="submit"
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950"
                  >
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    Save Investigation Update
                  </button>
                </form>
              )}

              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
                  Investigation Timeline &amp; Notes
                </h4>
                <div className="space-y-2 max-h-44 overflow-y-auto">
                  {selected.notes.map((n) => (
                    <div key={n.id} className="bg-slate-900/70 border border-slate-800 rounded-lg p-2.5 text-xs">
                      <div className="flex justify-between text-[11px] text-slate-400 mb-1">
                        <span className="text-cyan-300 font-semibold">{n.author_email}</span>
                        <span>{new Date(n.created_at).toLocaleString()}</span>
                      </div>
                      <p className="text-slate-200">{n.content}</p>
                    </div>
                  ))}
                  {selected.notes.length === 0 && (
                    <p className="text-xs text-slate-500">No investigation notes recorded yet.</p>
                  )}
                </div>
              </div>
            </>
          ) : (
            <div className="py-20 text-center text-sm text-slate-500">
              Select an incident from the queue to examine telemetry and remediation history.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
