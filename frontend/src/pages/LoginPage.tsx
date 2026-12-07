import React, { useEffect, useState } from "react";
import { AlertCircle, Lock, Mail, ShieldCheck } from "lucide-react";
import { apiFetch } from "../lib/api";
import { User } from "../types";

interface LoginPageProps {
  onLoginSuccess: (token: string, user: User) => void;
  sessionMessage?: string | null;
}

interface DemoRoleInfo {
  role: string;
  email: string;
}

export function LoginPage({ onLoginSuccess, sessionMessage }: LoginPageProps) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [demoRoles, setDemoRoles] = useState<DemoRoleInfo[]>([]);

  useEffect(() => {
    apiFetch<{ demo_enabled: boolean; roles: DemoRoleInfo[] }>("/api/auth/demo-mode")
      .then((res) => {
        if (res.demo_enabled) {
          setDemoRoles(res.roles);
          if (res.roles.length > 0) {
            setEmail(res.roles[0].email);
          }
        }
      })
      .catch(() => {
        // Ignore if backend unavailable
      });
  }, []);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await apiFetch<{ access_token: string; user: User }>("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ email, password }),
      });
      onLoginSuccess(res.access_token, res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen bg-[#060b14] flex items-center justify-center p-4 relative overflow-hidden">
      <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top,_rgba(14,165,233,0.16),transparent_55%)] pointer-events-none" />
      <div className="w-full max-w-md relative z-10">
        <div className="soc-panel rounded-2xl p-8 border border-cyan-500/20">
          <div className="flex flex-col items-center text-center mb-7">
            <div className="w-14 h-14 rounded-2xl bg-gradient-to-br from-cyan-500 to-blue-600 flex items-center justify-center shadow-lg shadow-cyan-500/25 mb-4">
              <ShieldCheck className="w-8 h-8 text-white" />
            </div>
            <h1 className="text-2xl font-bold tracking-tight text-white">SENTINELX SIEM</h1>
            <p className="text-sm text-slate-400 mt-1">
              Real-Time Security Incident Detection &amp; Operations Center
            </p>
          </div>

          {(error || sessionMessage) && (
            <div className="mb-5 flex items-start gap-2.5 rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-xs text-red-300">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-red-400" />
              <span>{error || sessionMessage}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="block text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
                Operator Email
              </label>
              <div className="relative">
                <Mail className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="operator@organization.io"
                  className="w-full bg-[#060b14] border border-slate-700/80 focus:border-cyan-400 rounded-lg pl-10 pr-3.5 py-2.5 text-sm text-white placeholder-slate-500 outline-none transition-colors"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
                Password
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter your password"
                  className="w-full bg-[#060b14] border border-slate-700/80 focus:border-cyan-400 rounded-lg pl-10 pr-3.5 py-2.5 text-sm text-white placeholder-slate-500 outline-none transition-colors"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full py-2.5 px-4 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-white font-semibold text-sm shadow-lg shadow-cyan-500/20 disabled:opacity-60 transition-all"
            >
              {loading ? "Authenticating..." : "Sign In to SOC Console"}
            </button>
          </form>

          {demoRoles.length > 0 && (
            <div className="mt-6 pt-5 border-t border-slate-800/80">
              <p className="text-[11px] uppercase tracking-wider font-semibold text-cyan-400 mb-2">
                Demonstration Accounts Active
              </p>
              <div className="grid grid-cols-1 gap-1.5">
                {demoRoles.map((r) => (
                  <button
                    key={r.email}
                    type="button"
                    onClick={() => setEmail(r.email)}
                    className="flex items-center justify-between text-left px-3 py-1.5 rounded-md bg-slate-900/80 hover:bg-slate-800 border border-slate-800 text-xs transition-colors"
                  >
                    <span className="font-mono text-slate-300">{r.email}</span>
                    <span className="text-[10px] font-semibold text-cyan-300">{r.role}</span>
                  </button>
                ))}
              </div>
              <p className="mt-2 text-[11px] text-slate-500">
                Select an account to populate email, then enter the configured password from your environment.
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
