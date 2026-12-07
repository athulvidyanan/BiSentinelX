import React, { useEffect, useState } from "react";
import { Play, RotateCcw, ShieldAlert, Sparkles, Terminal } from "lucide-react";
import { apiFetch } from "../lib/api";

interface ScenarioDef {
  id: string;
  name: string;
  description: string;
}

interface ThreatDetectionPageProps {
  canOperate: boolean;
  isAdmin: boolean;
  onDataChanged: () => void;
  onUnauthorized: () => void;
}

export function ThreatDetectionPage({
  canOperate,
  isAdmin,
  onDataChanged,
  onUnauthorized,
}: ThreatDetectionPageProps) {
  const [scenarios, setScenarios] = useState<ScenarioDef[]>([]);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  useEffect(() => {
    apiFetch<ScenarioDef[]>("/api/simulator/scenarios", {}, onUnauthorized)
      .then(setScenarios)
      .catch(() => {});
  }, []);

  async function runAction(key: string, endpoint: string) {
    setBusyKey(key);
    setStatusMsg(null);
    try {
      const res = await apiFetch<Record<string, unknown>>(endpoint, { method: "POST" }, onUnauthorized);
      if (key === "reset") {
        setStatusMsg(
          `Reset completed: removed ${res.events_deleted ?? 0} simulated events and ${res.incidents_deleted ?? 0} incidents.`
        );
      } else {
        setStatusMsg(
          `[SIMULATED] Pipeline executed: ${res.events_processed ?? 0} events processed, ${res.alerts_generated ?? 0} alerts generated, ${res.incidents_created ?? 0} incidents created.`
        );
      }
      onDataChanged();
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Simulation error.");
    } finally {
      setBusyKey(null);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-xl font-bold text-white">Threat Detection &amp; Simulation Lab</h2>
            <span className="px-2 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider bg-indigo-500/20 text-indigo-300 border border-indigo-400/30">
              Controlled Synthetic Telemetry
            </span>
          </div>
          <p className="text-sm text-slate-400 mt-1">
            Execute synthetic scenarios through the live log normalizer, SIEM rule engine, and WebSocket alert pipeline.
          </p>
        </div>

        {canOperate && (
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => runAction("sample", "/api/simulator/sample?count=12")}
              disabled={busyKey !== null}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 disabled:opacity-50"
            >
              <Sparkles className="w-3.5 h-3.5 text-cyan-400" />
              Generate Sample Events
            </button>
            <button
              onClick={() => runAction("all", "/api/simulator/run-all")}
              disabled={busyKey !== null}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/40 disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5" />
              Run All Scenarios
            </button>
            <button
              onClick={() => runAction("reset", `/api/simulator/reset${isAdmin ? "?include_all=false" : ""}`)}
              disabled={busyKey !== null}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-semibold bg-red-500/15 hover:bg-red-500/25 text-red-300 border border-red-500/40 disabled:opacity-50"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              Reset Demo Data
            </button>
          </div>
        )}
      </div>

      {statusMsg && (
        <div className="rounded-xl border border-cyan-500/35 bg-cyan-500/10 px-4 py-3 text-xs text-cyan-200 flex items-center gap-2">
          <Terminal className="w-4 h-4 text-cyan-400 shrink-0" />
          <span>{statusMsg}</span>
        </div>
      )}

      {/* Risk Scoring Matrix */}
      <div className="soc-panel rounded-xl p-5">
        <h3 className="text-sm font-semibold text-white mb-3">Explainable Risk Scoring Matrix</h3>
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
          <div className="rounded-lg p-3 bg-red-500/10 border border-red-500/30">
            <div className="font-bold text-red-400">CRITICAL (90–100)</div>
            <p className="text-slate-300 mt-1">Immediate response: data exfiltration, privilege escalation, or multi-rule hits.</p>
          </div>
          <div className="rounded-lg p-3 bg-orange-500/10 border border-orange-500/30">
            <div className="font-bold text-orange-400">HIGH (70–89)</div>
            <p className="text-slate-300 mt-1">Active threat: brute-force bursts, SQLi signatures, or anomalous logins.</p>
          </div>
          <div className="rounded-lg p-3 bg-yellow-500/10 border border-yellow-500/30">
            <div className="font-bold text-yellow-300">MEDIUM (40–69)</div>
            <p className="text-slate-300 mt-1">Elevated suspicion requiring analyst triage and baseline comparison.</p>
          </div>
          <div className="rounded-lg p-3 bg-emerald-500/10 border border-emerald-500/30">
            <div className="font-bold text-emerald-400">LOW (0–39)</div>
            <p className="text-slate-300 mt-1">Routine operational telemetry or isolated minor authentication errors.</p>
          </div>
        </div>
      </div>

      {/* Individual Scenario Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        {scenarios.map((sc) => (
          <div key={sc.id} className="soc-panel rounded-xl p-5 flex flex-col justify-between gap-4">
            <div>
              <div className="flex items-center justify-between gap-2">
                <div className="p-2 rounded-lg bg-cyan-500/10 text-cyan-400">
                  <ShieldAlert className="w-4 h-4" />
                </div>
                <span className="text-[10px] font-mono uppercase text-indigo-300 bg-indigo-500/15 px-2 py-0.5 rounded border border-indigo-400/30">
                  Simulated
                </span>
              </div>
              <h4 className="text-sm font-bold text-white mt-3">{sc.name}</h4>
              <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">{sc.description}</p>
            </div>
            {canOperate ? (
              <button
                onClick={() => runAction(sc.id, `/api/simulator/scenario/${sc.id}`)}
                disabled={busyKey !== null}
                className="w-full inline-flex items-center justify-center gap-2 py-2 px-3 rounded-lg text-xs font-semibold bg-slate-800 hover:bg-cyan-500/20 text-cyan-300 border border-slate-700 hover:border-cyan-500/40 disabled:opacity-50 transition-colors"
              >
                <Play className="w-3.5 h-3.5" />
                {busyKey === sc.id ? "Executing..." : "Run Scenario"}
              </button>
            ) : (
              <div className="text-[11px] text-slate-500 italic">Read-only viewer role cannot trigger simulations.</div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
