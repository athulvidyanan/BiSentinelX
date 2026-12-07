import React, { useCallback, useEffect, useRef, useState } from "react";
import { Bell, Menu, ShieldAlert } from "lucide-react";
import { Sidebar } from "./components/Sidebar";
import { apiFetch, getStoredToken, getWebSocketUrl, setStoredToken } from "./lib/api";
import { AlertsPage } from "./pages/AlertsPage";
import { AnalyticsReportsPage } from "./pages/AnalyticsReportsPage";
import { EventsPage } from "./pages/EventsPage";
import { IncidentsPage } from "./pages/IncidentsPage";
import { LoginPage } from "./pages/LoginPage";
import { OverviewPage } from "./pages/OverviewPage";
import { RulesSettingsPage } from "./pages/RulesSettingsPage";
import { ThreatDetectionPage } from "./pages/ThreatDetectionPage";
import { AlertItem, AnalyticsSeries, DashboardSummary, NavSection, User } from "./types";

export function App() {
  const [user, setUser] = useState<User | null>(null);
  const [authChecking, setAuthChecking] = useState(true);
  const [sessionMsg, setSessionMsg] = useState<string | null>(null);
  const [activeNav, setActiveNav] = useState<NavSection>("overview");
  const [mobileOpen, setMobileOpen] = useState(false);

  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [analytics, setAnalytics] = useState<AnalyticsSeries | null>(null);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [wsConnected, setWsConnected] = useState(false);
  const [toastAlert, setToastAlert] = useState<AlertItem | null>(null);
  const [simulating, setSimulating] = useState(false);
  const wsRef = useRef<WebSocket | null>(null);

  const handleUnauthorized = useCallback(() => {
    setStoredToken(null);
    setUser(null);
    setSessionMsg("Your session expired or is unauthorized. Please sign in.");
  }, []);

  const refreshDashboardData = useCallback(
    async (hours = 24) => {
      try {
        const [sumRes, anaRes, altRes] = await Promise.all([
          apiFetch<DashboardSummary>("/api/dashboard/summary", {}, handleUnauthorized),
          apiFetch<AnalyticsSeries>(`/api/dashboard/analytics?hours=${hours}`, {}, handleUnauthorized),
          apiFetch<AlertItem[]>("/api/alerts?limit=100", {}, handleUnauthorized),
        ]);
        setSummary(sumRes);
        setAnalytics(anaRes);
        setAlerts(altRes);
      } catch {
        // Handled by apiFetch
      }
    },
    [handleUnauthorized]
  );

  useEffect(() => {
    const token = getStoredToken();
    if (!token) {
      setAuthChecking(false);
      return;
    }
    apiFetch<User>("/api/auth/me", {}, handleUnauthorized)
      .then((u) => {
        setUser(u);
        refreshDashboardData();
      })
      .catch(() => {})
      .finally(() => setAuthChecking(false));
  }, [handleUnauthorized, refreshDashboardData]);

  // WebSocket real-time alerts listener
  useEffect(() => {
    if (!user) return;
    const token = getStoredToken();
    if (!token) return;

    let cancelled = false;
    function connect() {
      if (cancelled) return;
      const ws = new WebSocket(getWebSocketUrl(token!));
      wsRef.current = ws;

      ws.onopen = () => setWsConnected(true);
      ws.onclose = () => {
        setWsConnected(false);
        if (!cancelled) {
          setTimeout(connect, 4000);
        }
      };
      ws.onmessage = (evt) => {
        try {
          const msg = JSON.parse(evt.data);
          if (msg.type === "new_alert" && msg.alert) {
            setToastAlert(msg.alert);
            refreshDashboardData();
            setTimeout(() => setToastAlert(null), 6000);
          }
        } catch {
          // ignore
        }
      };
    }

    connect();
    return () => {
      cancelled = true;
      wsRef.current?.close();
    };
  }, [user, refreshDashboardData]);

  function handleLoginSuccess(token: string, loggedUser: User) {
    setStoredToken(token);
    setUser(loggedUser);
    setSessionMsg(null);
    setActiveNav("overview");
    refreshDashboardData();
  }

  async function handleLogout() {
    try {
      await apiFetch("/api/auth/logout", { method: "POST" });
    } catch {
      // ignore
    }
    setStoredToken(null);
    setUser(null);
    setSessionMsg(null);
  }

  async function handleRunSimulationAll() {
    setSimulating(true);
    try {
      await apiFetch("/api/simulator/run-all", { method: "POST" }, handleUnauthorized);
      await refreshDashboardData();
    } finally {
      setSimulating(false);
    }
  }

  if (authChecking) {
    return (
      <div className="min-h-screen bg-[#060b14] flex items-center justify-center text-sm text-cyan-300">
        Initializing SentinelX SOC Console...
      </div>
    );
  }

  if (!user) {
    return <LoginPage onLoginSuccess={handleLoginSuccess} sessionMessage={sessionMsg} />;
  }

  const canOperate = user.role === "ADMINISTRATOR" || user.role === "SECURITY_ANALYST";
  const isAdmin = user.role === "ADMINISTRATOR";
  const unreadAlerts = alerts.filter((a) => a.status === "New").length;

  return (
    <div className="min-h-screen bg-[#060b14] text-slate-100 flex">
      <Sidebar
        active={activeNav}
        onSelect={setActiveNav}
        user={user}
        onLogout={handleLogout}
        unreadAlerts={unreadAlerts}
        wsConnected={wsConnected}
        mobileOpen={mobileOpen}
        onCloseMobile={() => setMobileOpen(false)}
      />

      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar */}
        <header className="h-14 border-b border-slate-800/80 bg-[#080f1d]/90 backdrop-blur px-4 sm:px-6 flex items-center justify-between sticky top-0 z-30">
          <div className="flex items-center gap-3">
            <button
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-1.5 rounded-lg text-slate-300 hover:bg-slate-800"
              aria-label="Open menu"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="text-xs font-mono text-slate-400 hidden sm:block">
              SOC STATUS:{" "}
              <span className="text-emerald-400 font-semibold">MONITORING ACTIVE</span>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <button
              onClick={() => setActiveNav("alerts")}
              className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700/80 text-xs text-slate-200 hover:border-cyan-500/40"
            >
              <Bell className="w-3.5 h-3.5 text-cyan-400" />
              <span>{unreadAlerts} New Alerts</span>
            </button>
          </div>
        </header>

        {/* Live WebSocket Alert Toast */}
        {toastAlert && (
          <div className="mx-4 sm:mx-6 mt-4 rounded-xl border border-red-500/50 bg-red-950/60 px-4 py-3 flex items-center justify-between gap-3 shadow-lg">
            <div className="flex items-center gap-2.5 text-xs">
              <ShieldAlert className="w-4 h-4 text-red-400 shrink-0" />
              <span className="font-semibold text-white">LIVE ALERT: {toastAlert.title}</span>
              <span className="text-red-200 truncate max-w-xl">{toastAlert.description}</span>
            </div>
            <button
              onClick={() => setActiveNav("alerts")}
              className="text-xs font-semibold text-cyan-300 hover:text-cyan-200 shrink-0"
            >
              Triage &rarr;
            </button>
          </div>
        )}

        {/* Active View */}
        <main className="flex-1 p-4 sm:p-6 max-w-[1600px] w-full mx-auto">
          {activeNav === "overview" && (
            <OverviewPage
              summary={summary}
              analytics={analytics}
              alerts={alerts}
              canOperate={canOperate}
              onNavigate={setActiveNav}
              onRunSimulationAll={handleRunSimulationAll}
              simulating={simulating}
            />
          )}
          {(activeNav === "events" || activeNav === "logs") && (
            <EventsPage
              mode={activeNav}
              canOperate={canOperate}
              onDataChanged={() => refreshDashboardData()}
              onUnauthorized={handleUnauthorized}
            />
          )}
          {activeNav === "threat-detection" && (
            <ThreatDetectionPage
              canOperate={canOperate}
              isAdmin={isAdmin}
              onDataChanged={() => refreshDashboardData()}
              onUnauthorized={handleUnauthorized}
            />
          )}
          {activeNav === "alerts" && (
            <AlertsPage
              alerts={alerts}
              canOperate={canOperate}
              onRefresh={() => refreshDashboardData()}
              onUnauthorized={handleUnauthorized}
            />
          )}
          {activeNav === "incidents" && (
            <IncidentsPage
              canOperate={canOperate}
              onDataChanged={() => refreshDashboardData()}
              onUnauthorized={handleUnauthorized}
            />
          )}
          {(activeNav === "analytics" || activeNav === "reports") && (
            <AnalyticsReportsPage
              mode={activeNav}
              analytics={analytics}
              onRefreshAnalytics={(h) => refreshDashboardData(h)}
              onUnauthorized={handleUnauthorized}
            />
          )}
          {(activeNav === "rules" || activeNav === "settings") && (
            <RulesSettingsPage
              mode={activeNav}
              isAdmin={isAdmin}
              onUnauthorized={handleUnauthorized}
            />
          )}
        </main>
      </div>
    </div>
  );
}

export default App;
