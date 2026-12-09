import React, { useEffect, useState } from "react";
import { ChevronLeft, ChevronRight, FileUp, PlusCircle, Search, X } from "lucide-react";
import { RiskScoreMeter, SeverityBadge, SimulatedTag } from "../components/Badge";
import { apiFetch } from "../lib/api";
import { IngestSummary, PaginatedEvents, SecurityEvent } from "../types";

interface EventsPageProps {
  mode: "events" | "logs";
  canOperate: boolean;
  onDataChanged: () => void;
  onUnauthorized: () => void;
}

export function EventsPage({ mode, canOperate, onDataChanged, onUnauthorized }: EventsPageProps) {
  const [data, setData] = useState<PaginatedEvents | null>(null);
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [category, setCategory] = useState("");
  const [simulatedOnly, setSimulatedOnly] = useState<string>("");
  const [loading, setLoading] = useState(false);
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);

  // Manual ingestion & CSV upload states
  const [showIngestForm, setShowIngestForm] = useState(false);
  const [ingestMessage, setIngestMessage] = useState("");
  const [ingestIp, setIngestIp] = useState("");
  const [ingestUser, setIngestUser] = useState("");
  const [ingestCategory, setIngestCategory] = useState("application");
  const [ingestOutcome, setIngestOutcome] = useState("failure");
  const [ingestQuery, setIngestQuery] = useState("");
  const [uploadNotice, setUploadNotice] = useState<string | null>(null);
  const [errorNotice, setErrorNotice] = useState<string | null>(null);

  async function loadEvents(targetPage = page) {
    setLoading(true);
    try {
      const params = new URLSearchParams({ page: String(targetPage), page_size: "20" });
      if (search.trim()) params.set("search", search.trim());
      if (severity) params.set("severity", severity);
      if (category) params.set("category", category);
      if (simulatedOnly !== "") params.set("is_simulated", simulatedOnly);
      const res = await apiFetch<PaginatedEvents>(`/api/events?${params.toString()}`, {}, onUnauthorized);
      setData(res);
    } catch (err) {
      setErrorNotice(err instanceof Error ? err.message : "Failed to fetch events.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadEvents(page);
  }, [page, severity, category, simulatedOnly]);

  async function handleCsvUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploadNotice(null);
    setErrorNotice(null);
    const form = new FormData();
    form.append("file", file);
    try {
      const res = await apiFetch<IngestSummary>(
        "/api/events/upload-csv",
        { method: "POST", body: form },
        onUnauthorized
      );
      setUploadNotice(
        `CSV processed: ${res.processed} events ingested, ${res.duplicates_skipped} duplicates skipped, ${res.invalid_records} invalid, ${res.alerts_generated} alerts triggered.`
      );
      loadEvents(1);
      onDataChanged();
    } catch (err) {
      setErrorNotice(err instanceof Error ? err.message : "CSV upload failed.");
    } finally {
      e.target.value = "";
    }
  }

  async function handleManualIngest(e: React.FormEvent) {
    e.preventDefault();
    setUploadNotice(null);
    setErrorNotice(null);
    try {
      const res = await apiFetch<IngestSummary>(
        "/api/events/ingest",
        {
          method: "POST",
          body: JSON.stringify({
            source_type: "api",
            category: ingestCategory,
            outcome: ingestOutcome,
            source_ip: ingestIp || null,
            username: ingestUser || null,
            query_text: ingestQuery || null,
            message: ingestMessage,
          }),
        },
        onUnauthorized
      );
      setUploadNotice(
        `Event ingested (${res.processed} new, ${res.alerts_generated} alerts generated).`
      );
      setIngestMessage("");
      setIngestQuery("");
      setShowIngestForm(false);
      loadEvents(1);
      onDataChanged();
    } catch (err) {
      setErrorNotice(err instanceof Error ? err.message : "Ingestion failed.");
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white">
            {mode === "logs" ? "Log Management & Ingestion" : "Security Events Stream"}
          </h2>
          <p className="text-sm text-slate-400">
            Searchable normalized telemetry stored in PostgreSQL with explainable risk scoring.
          </p>
        </div>

        {canOperate && (
          <div className="flex flex-wrap items-center gap-2.5">
            <label className="cursor-pointer inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors">
              <FileUp className="w-3.5 h-3.5 text-cyan-400" />
              Upload CSV Logs
              <input type="file" accept=".csv" onChange={handleCsvUpload} className="hidden" />
            </label>
            <button
              onClick={() => setShowIngestForm((v) => !v)}
              className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/40 transition-colors"
            >
              <PlusCircle className="w-3.5 h-3.5" />
              Ingest Event via API
            </button>
          </div>
        )}
      </div>

      {uploadNotice && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-300">
          {uploadNotice}
        </div>
      )}
      {errorNotice && (
        <div className="rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-2.5 text-xs text-red-300">
          {errorNotice}
        </div>
      )}

      {showIngestForm && canOperate && (
        <form onSubmit={handleManualIngest} className="soc-panel rounded-xl p-5 space-y-4">
          <h3 className="text-sm font-semibold text-white">Ingest Security Log Event</h3>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <select
              value={ingestCategory}
              onChange={(e) => setIngestCategory(e.target.value)}
              className="bg-[#060b14] border border-slate-700 rounded-lg px-3 py-2 text-xs text-white"
            >
              <option value="authentication">authentication</option>
              <option value="database">database</option>
              <option value="application">application</option>
              <option value="iam">iam</option>
              <option value="system">system</option>
            </select>
            <select
              value={ingestOutcome}
              onChange={(e) => setIngestOutcome(e.target.value)}
              className="bg-[#060b14] border border-slate-700 rounded-lg px-3 py-2 text-xs text-white"
            >
              <option value="failure">failure</option>
              <option value="blocked">blocked</option>
              <option value="success">success</option>
            </select>
            <input
              type="text"
              placeholder="Source IP (e.g. 203.0.113.10)"
              value={ingestIp}
              onChange={(e) => setIngestIp(e.target.value)}
              className="bg-[#060b14] border border-slate-700 rounded-lg px-3 py-2 text-xs text-white"
            />
            <input
              type="text"
              placeholder="Username (e.g. j.doe)"
              value={ingestUser}
              onChange={(e) => setIngestUser(e.target.value)}
              className="bg-[#060b14] border border-slate-700 rounded-lg px-3 py-2 text-xs text-white"
            />
          </div>
          <input
            type="text"
            required
            placeholder="Log message (e.g. Failed login attempt or suspicious SQL query)"
            value={ingestMessage}
            onChange={(e) => setIngestMessage(e.target.value)}
            className="w-full bg-[#060b14] border border-slate-700 rounded-lg px-3 py-2 text-xs text-white"
          />
          <input
            type="text"
            placeholder="Optional SQL query / payload"
            value={ingestQuery}
            onChange={(e) => setIngestQuery(e.target.value)}
            className="w-full bg-[#060b14] border border-slate-700 rounded-lg px-3 py-2 text-xs text-white font-mono"
          />
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowIngestForm(false)}
              className="px-3 py-1.5 rounded-lg text-xs text-slate-400 hover:text-white"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500 text-slate-950 hover:bg-cyan-400"
            >
              Submit to SIEM Pipeline
            </button>
          </div>
        </form>
      )}

      {/* Filters */}
      <div className="soc-panel rounded-xl p-4 flex flex-wrap items-center gap-3">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            setPage(1);
            loadEvents(1);
          }}
          className="flex-1 min-w-[220px] relative"
        >
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search message, IP, username, table, event UID..."
            className="w-full bg-[#060b14] border border-slate-700/80 rounded-lg pl-9 pr-3 py-2 text-xs text-white placeholder-slate-500 outline-none focus:border-cyan-400"
          />
        </form>
        <select
          value={severity}
          onChange={(e) => {
            setSeverity(e.target.value);
            setPage(1);
          }}
          className="bg-[#060b14] border border-slate-700/80 rounded-lg px-3 py-2 text-xs text-slate-200"
        >
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <select
          value={category}
          onChange={(e) => {
            setCategory(e.target.value);
            setPage(1);
          }}
          className="bg-[#060b14] border border-slate-700/80 rounded-lg px-3 py-2 text-xs text-slate-200"
        >
          <option value="">All Categories</option>
          <option value="authentication">Authentication</option>
          <option value="database">Database</option>
          <option value="application">Application</option>
          <option value="iam">IAM / Privilege</option>
          <option value="system">System</option>
        </select>
        <select
          value={simulatedOnly}
          onChange={(e) => {
            setSimulatedOnly(e.target.value);
            setPage(1);
          }}
          className="bg-[#060b14] border border-slate-700/80 rounded-lg px-3 py-2 text-xs text-slate-200"
        >
          <option value="">All Sources</option>
          <option value="false">Live / Uploaded Only</option>
          <option value="true">Simulated Only</option>
        </select>
        <button
          onClick={() => loadEvents(page)}
          className="px-3 py-2 rounded-lg text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700"
        >
          Search
        </button>
      </div>

      {/* Table */}
      <div className="soc-panel rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs table-fixed">
            <thead className="bg-slate-900/80 border-b border-slate-800 text-slate-400 uppercase tracking-wider">
              <tr>
                <th className="py-2.5 px-2.5 w-[120px]">Time (UTC)</th>
                <th className="py-2.5 px-2.5 w-[150px]">Category / Action</th>
                <th className="py-2.5 px-2.5 w-[112px]">Source IP</th>
                <th className="py-2.5 px-2.5 w-[96px]">User</th>
                <th className="py-2.5 px-2.5 w-[82px]">Severity</th>
                <th className="py-2.5 px-2.5 w-[96px]">Risk</th>
                <th className="py-2.5 px-2.5">Message</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {loading && (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-400">
                    Loading normalized security events...
                  </td>
                </tr>
              )}
              {!loading &&
                data?.items.map((ev) => (
                  <tr
                    key={ev.id}
                    onClick={() => setSelectedEvent(ev)}
                    className="hover:bg-cyan-500/5 cursor-pointer transition-colors"
                  >
                    <td
                      className="py-2.5 px-2.5 font-mono text-slate-300 whitespace-nowrap truncate"
                      title={new Date(ev.timestamp).toISOString()}
                    >
                      {new Date(ev.timestamp).toISOString().slice(5, 19).replace("T", " ")}
                    </td>
                    <td className="py-2.5 px-2.5 truncate" title={`${ev.category} / ${ev.action}`}>
                      <span className="text-cyan-300 font-medium">{ev.category}</span>
                      <span className="text-slate-500"> / {ev.action}</span>
                    </td>
                    <td className="py-2.5 px-2.5 font-mono text-slate-300 truncate">{ev.source_ip || "-"}</td>
                    <td className="py-2.5 px-2.5 text-slate-300 truncate">{ev.username || "-"}</td>
                    <td className="py-2.5 px-2.5 whitespace-nowrap">
                      <SeverityBadge severity={ev.severity} />
                    </td>
                    <td className="py-2.5 px-2.5">
                      <RiskScoreMeter score={ev.risk_score} />
                    </td>
                    <td className="py-2.5 px-2.5 min-w-0">
                      <div className="flex items-center gap-1.5 min-w-0">
                        <SimulatedTag isSimulated={ev.is_simulated} />
                        <span className="truncate text-slate-200">{ev.message}</span>
                      </div>
                    </td>
                  </tr>
                ))}
              {!loading && data?.items.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-500">
                    No matching security events found.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        {data && (
          <div className="flex items-center justify-between px-4 py-3 border-t border-slate-800 text-xs text-slate-400">
            <span>
              Page {data.page} of {data.total_pages} ({data.total} events)
            </span>
            <div className="flex items-center gap-2">
              <button
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="p-1.5 rounded border border-slate-700 hover:bg-slate-800 disabled:opacity-40"
              >
                <ChevronLeft className="w-4 h-4" />
              </button>
              <button
                disabled={page >= data.total_pages}
                onClick={() => setPage((p) => Math.min(data.total_pages, p + 1))}
                className="p-1.5 rounded border border-slate-700 hover:bg-slate-800 disabled:opacity-40"
              >
                <ChevronRight className="w-4 h-4" />
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Event Detail Modal */}
      {selectedEvent && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="soc-panel rounded-2xl max-w-2xl w-full p-6 border border-cyan-500/30 max-h-[88vh] overflow-y-auto space-y-4">
            <div className="flex items-start justify-between gap-4">
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs text-cyan-400">{selectedEvent.event_uid}</span>
                  <SeverityBadge severity={selectedEvent.severity} />
                  <SimulatedTag isSimulated={selectedEvent.is_simulated} />
                </div>
                <h3 className="text-base font-bold text-white mt-1">Normalized Security Event Detail</h3>
              </div>
              <button onClick={() => setSelectedEvent(null)} className="text-slate-400 hover:text-white">
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 text-xs bg-[#060b14] p-3.5 rounded-xl border border-slate-800">
              <div>
                <div className="text-slate-500">Source IP</div>
                <div className="font-mono text-white mt-0.5">{selectedEvent.source_ip || "-"}</div>
              </div>
              <div>
                <div className="text-slate-500">Username</div>
                <div className="text-white mt-0.5">{selectedEvent.username || "-"}</div>
              </div>
              <div>
                <div className="text-slate-500">Risk Score</div>
                <div className="mt-1">
                  <RiskScoreMeter score={selectedEvent.risk_score} />
                </div>
              </div>
              <div>
                <div className="text-slate-500">Source / Outcome</div>
                <div className="text-white mt-0.5">
                  {selectedEvent.source_type} / {selectedEvent.outcome}
                </div>
              </div>
              <div>
                <div className="text-slate-500">Target / Table</div>
                <div className="text-white mt-0.5">
                  {selectedEvent.table_name || selectedEvent.target_resource || "-"}
                </div>
              </div>
              <div>
                <div className="text-slate-500">Bytes / Rows</div>
                <div className="font-mono text-white mt-0.5">
                  {selectedEvent.bytes_transferred.toLocaleString()} B / {selectedEvent.rows_affected.toLocaleString()}
                </div>
              </div>
            </div>

            <div>
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
                Explainable Risk Assessment ({selectedEvent.risk_level})
              </div>
              <ul className="space-y-1.5">
                {selectedEvent.risk_reasons.map((reason, idx) => (
                  <li
                    key={idx}
                    className="text-xs text-slate-200 bg-slate-900/90 border border-slate-800 rounded-lg px-3 py-2"
                  >
                    {reason}
                  </li>
                ))}
              </ul>
            </div>

            {selectedEvent.query_text && (
              <div>
                <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
                  Captured Query / Payload
                </div>
                <pre className="text-xs font-mono text-amber-300 bg-[#060b14] border border-slate-800 rounded-lg p-3 overflow-x-auto">
                  {selectedEvent.query_text}
                </pre>
              </div>
            )}

            <div>
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
                Raw Event Message
              </div>
              <p className="text-xs text-slate-200 bg-[#060b14] border border-slate-800 rounded-lg p-3">
                {selectedEvent.message}
              </p>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
