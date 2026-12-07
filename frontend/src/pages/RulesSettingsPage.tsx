import React, { useEffect, useState } from "react";
import { Save, Server, Shield, Sliders, UserPlus } from "lucide-react";
import { SeverityBadge, StatusBadge } from "../components/Badge";
import { apiFetch } from "../lib/api";
import { AuditLog, DetectionRule, IntegrationStatus, User, UserRole } from "../types";

interface RulesSettingsPageProps {
  mode: "rules" | "settings";
  isAdmin: boolean;
  onUnauthorized: () => void;
}

export function RulesSettingsPage({ mode, isAdmin, onUnauthorized }: RulesSettingsPageProps) {
  const [rules, setRules] = useState<DetectionRule[]>([]);
  const [integrations, setIntegrations] = useState<IntegrationStatus[]>([]);
  const [users, setUsers] = useState<User[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // New user creation form
  const [newEmail, setNewEmail] = useState("");
  const [newName, setNewName] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newRole, setNewRole] = useState<UserRole>("SECURITY_ANALYST");

  async function loadAll() {
    if (mode === "rules") {
      const data = await apiFetch<DetectionRule[]>("/api/rules", {}, onUnauthorized);
      setRules(data);
    } else {
      const ints = await apiFetch<IntegrationStatus[]>("/api/integrations/status", {}, onUnauthorized);
      setIntegrations(ints);
      if (isAdmin) {
        const [u, logs] = await Promise.all([
          apiFetch<User[]>("/api/users", {}, onUnauthorized),
          apiFetch<AuditLog[]>("/api/settings/audit-logs", {}, onUnauthorized),
        ]);
        setUsers(u);
        setAuditLogs(logs);
      }
    }
  }

  useEffect(() => {
    loadAll().catch(() => {});
  }, [mode, isAdmin]);

  async function updateRule(rule: DetectionRule, patch: Partial<DetectionRule>) {
    setNotice(null);
    setError(null);
    try {
      const updated = await apiFetch<DetectionRule>(
        `/api/rules/${rule.id}`,
        { method: "PATCH", body: JSON.stringify(patch) },
        onUnauthorized
      );
      setRules((prev) => prev.map((r) => (r.id === updated.id ? updated : r)));
      setNotice(`Rule ${updated.rule_code} configuration saved.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update rule.");
    }
  }

  async function createUser(e: React.FormEvent) {
    e.preventDefault();
    setNotice(null);
    setError(null);
    try {
      await apiFetch(
        "/api/users",
        {
          method: "POST",
          body: JSON.stringify({
            email: newEmail,
            full_name: newName,
            password: newPassword,
            role: newRole,
          }),
        },
        onUnauthorized
      );
      setNewEmail("");
      setNewName("");
      setNewPassword("");
      setNotice("New SOC user account created.");
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create user.");
    }
  }

  if (mode === "rules") {
    return (
      <div className="space-y-5">
        <div>
          <h2 className="text-xl font-bold text-white">SIEM Detection Rules</h2>
          <p className="text-sm text-slate-400">
            Configurable behavioral and signature rules evaluated on every ingested security event.
          </p>
        </div>

        {notice && (
          <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-300">
            {notice}
          </div>
        )}
        {error && (
          <div className="rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-2.5 text-xs text-red-300">
            {error}
          </div>
        )}

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {rules.map((rule) => (
            <div key={rule.id} className="soc-panel rounded-xl p-5 space-y-4">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2">
                    <Sliders className="w-4 h-4 text-cyan-400" />
                    <span className="font-mono text-xs text-cyan-300">{rule.rule_code}</span>
                    <SeverityBadge severity={rule.severity} />
                  </div>
                  <h3 className="text-sm font-bold text-white mt-1.5">{rule.name}</h3>
                  <p className="text-xs text-slate-400 mt-1">{rule.description}</p>
                </div>
                {isAdmin && (
                  <button
                    onClick={() => updateRule(rule, { enabled: !rule.enabled })}
                    className={`px-3 py-1 rounded-full text-[11px] font-semibold border transition-colors ${
                      rule.enabled
                        ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
                        : "bg-slate-800 text-slate-400 border-slate-700"
                    }`}
                  >
                    {rule.enabled ? "Enabled" : "Disabled"}
                  </button>
                )}
              </div>

              <div className="grid grid-cols-3 gap-3 text-xs bg-[#060b14] p-3 rounded-lg border border-slate-800">
                <div>
                  <div className="text-slate-500">Threshold</div>
                  {isAdmin ? (
                    <input
                      type="number"
                      min={1}
                      defaultValue={rule.threshold_value}
                      onBlur={(e) => {
                        const v = Number(e.target.value);
                        if (v >= 1 && v !== rule.threshold_value) {
                          updateRule(rule, { threshold_value: v });
                        }
                      }}
                      className="mt-1 w-full bg-slate-900 border border-slate-700 rounded px-2 py-1 text-white font-mono"
                    />
                  ) : (
                    <div className="font-mono text-white mt-1">{rule.threshold_value}</div>
                  )}
                </div>
                <div>
                  <div className="text-slate-500">Window (min)</div>
                  {isAdmin ? (
                    <input
                      type="number"
                      min={1}
                      defaultValue={rule.window_minutes}
                      onBlur={(e) => {
                        const v = Number(e.target.value);
                        if (v >= 1 && v !== rule.window_minutes) {
                          updateRule(rule, { window_minutes: v });
                        }
                      }}
                      className="mt-1 w-full bg-slate-900 border border-slate-700 rounded px-2 py-1 text-white font-mono"
                    />
                  ) : (
                    <div className="font-mono text-white mt-1">{rule.window_minutes}m</div>
                  )}
                </div>
                <div>
                  <div className="text-slate-500">Risk Weight</div>
                  {isAdmin ? (
                    <input
                      type="number"
                      min={1}
                      max={100}
                      defaultValue={rule.risk_weight}
                      onBlur={(e) => {
                        const v = Number(e.target.value);
                        if (v >= 1 && v <= 100 && v !== rule.risk_weight) {
                          updateRule(rule, { risk_weight: v });
                        }
                      }}
                      className="mt-1 w-full bg-slate-900 border border-slate-700 rounded px-2 py-1 text-white font-mono"
                    />
                  ) : (
                    <div className="font-mono text-white mt-1">{rule.risk_weight}</div>
                  )}
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-white">System Settings &amp; Integrations</h2>
        <p className="text-sm text-slate-400">
          Live SIEM service connectivity, RBAC user management, and security audit trail.
        </p>
      </div>

      {notice && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-300">
          {notice}
        </div>
      )}
      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-2.5 text-xs text-red-300">
          {error}
        </div>
      )}

      {/* Integration Connectivity */}
      <div className="soc-panel rounded-xl p-5 space-y-4">
        <div className="flex items-center gap-2">
          <Server className="w-4 h-4 text-cyan-400" />
          <h3 className="text-sm font-semibold text-white">External SIEM &amp; Log Pipeline Integrations</h3>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {integrations.map((intg) => (
            <div key={intg.name} className="bg-[#060b14] border border-slate-800 rounded-xl p-4">
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-semibold text-white">{intg.name}</span>
                <StatusBadge status={intg.status} />
              </div>
              <p className="text-xs text-slate-400 mt-1.5">{intg.details}</p>
              {intg.endpoint && (
                <p className="text-[11px] font-mono text-slate-500 mt-1 truncate">{intg.endpoint}</p>
              )}
            </div>
          ))}
        </div>
      </div>

      {/* User Management (Admin Only) */}
      {isAdmin ? (
        <>
          <div className="soc-panel rounded-xl p-5 space-y-4">
            <div className="flex items-center gap-2">
              <Shield className="w-4 h-4 text-cyan-400" />
              <h3 className="text-sm font-semibold text-white">RBAC User Management</h3>
            </div>

            <form onSubmit={createUser} className="grid grid-cols-1 sm:grid-cols-5 gap-2.5">
              <input
                type="email"
                required
                placeholder="Email"
                value={newEmail}
                onChange={(e) => setNewEmail(e.target.value)}
                className="bg-[#060b14] border border-slate-700 rounded-lg px-3 py-2 text-xs text-white"
              />
              <input
                type="text"
                required
                placeholder="Full Name"
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                className="bg-[#060b14] border border-slate-700 rounded-lg px-3 py-2 text-xs text-white"
              />
              <input
                type="password"
                required
                minLength={8}
                placeholder="Password (min 8 chars)"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="bg-[#060b14] border border-slate-700 rounded-lg px-3 py-2 text-xs text-white"
              />
              <select
                value={newRole}
                onChange={(e) => setNewRole(e.target.value as UserRole)}
                className="bg-[#060b14] border border-slate-700 rounded-lg px-3 py-2 text-xs text-white"
              >
                <option value="ADMINISTRATOR">ADMINISTRATOR</option>
                <option value="SECURITY_ANALYST">SECURITY_ANALYST</option>
                <option value="VIEWER">VIEWER</option>
              </select>
              <button
                type="submit"
                className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950"
              >
                <UserPlus className="w-3.5 h-3.5" />
                Add User
              </button>
            </form>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 uppercase">
                    <th className="py-2">Name</th>
                    <th className="py-2">Email</th>
                    <th className="py-2">Role</th>
                    <th className="py-2">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {users.map((u) => (
                    <tr key={u.id}>
                      <td className="py-2.5 text-white font-medium">{u.full_name}</td>
                      <td className="py-2.5 font-mono text-slate-300">{u.email}</td>
                      <td className="py-2.5 text-cyan-300 font-semibold">{u.role}</td>
                      <td className="py-2.5">
                        <span className={u.is_active ? "text-emerald-400" : "text-red-400"}>
                          {u.is_active ? "Active" : "Disabled"}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="soc-panel rounded-xl p-5 space-y-3">
            <h3 className="text-sm font-semibold text-white">Administrative Audit Trail</h3>
            <div className="max-h-56 overflow-y-auto divide-y divide-slate-800/70">
              {auditLogs.map((log) => (
                <div key={log.id} className="py-2 text-xs flex items-center justify-between gap-4">
                  <div>
                    <span className="font-mono text-cyan-300">{log.action}</span>
                    <span className="text-slate-400"> by {log.actor_email}</span>
                  </div>
                  <span className="font-mono text-[11px] text-slate-500">
                    {new Date(log.created_at).toLocaleString()}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </>
      ) : (
        <div className="soc-panel rounded-xl p-5 text-xs text-slate-400">
          Administrator privileges are required to manage RBAC user accounts and view audit logs.
        </div>
      )}
    </div>
  );
}
