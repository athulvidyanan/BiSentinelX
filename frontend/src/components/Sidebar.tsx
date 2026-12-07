import React from "react";
import {
  Activity,
  BarChart3,
  Bell,
  Database,
  FileText,
  Flame,
  LayoutDashboard,
  LogOut,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  X,
} from "lucide-react";
import { NavSection, User } from "../types";

interface SidebarProps {
  active: NavSection;
  onSelect: (section: NavSection) => void;
  user: User;
  onLogout: () => void;
  unreadAlerts: number;
  wsConnected: boolean;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

const NAV_ITEMS: Array<{ id: NavSection; label: string; icon: React.ReactNode }> = [
  { id: "overview", label: "Overview", icon: <LayoutDashboard className="w-4 h-4" /> },
  { id: "events", label: "Security Events", icon: <Activity className="w-4 h-4" /> },
  { id: "threat-detection", label: "Threat Detection", icon: <ShieldAlert className="w-4 h-4" /> },
  { id: "alerts", label: "Alerts", icon: <Bell className="w-4 h-4" /> },
  { id: "incidents", label: "Incident Management", icon: <Flame className="w-4 h-4" /> },
  { id: "logs", label: "Log Management", icon: <Database className="w-4 h-4" /> },
  { id: "analytics", label: "Security Analytics", icon: <BarChart3 className="w-4 h-4" /> },
  { id: "reports", label: "Audit Reports", icon: <FileText className="w-4 h-4" /> },
  { id: "rules", label: "Detection Rules", icon: <Sliders className="w-4 h-4" /> },
  { id: "settings", label: "System Settings", icon: <Settings className="w-4 h-4" /> },
];

export function Sidebar({
  active,
  onSelect,
  user,
  onLogout,
  unreadAlerts,
  wsConnected,
  mobileOpen,
  onCloseMobile,
}: SidebarProps) {
  const navContent = (
    <div className="flex flex-col h-full bg-[#080f1d] border-r border-slate-800/80 w-64">
      <div className="flex items-center justify-between px-5 py-4 border-b border-slate-800/80">
        <div className="flex items-center gap-2.5">
          <div className="w-9 h-9 rounded-lg bg-gradient-to-br from-cyan-500 to-blue-600 flex items-center justify-center shadow-lg shadow-cyan-500/20">
            <ShieldCheck className="w-5 h-5 text-white" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-wider text-white">SENTINELX</div>
            <div className="text-[10px] uppercase tracking-widest text-cyan-400 font-medium">
              SOC &amp; SIEM Platform
            </div>
          </div>
        </div>
        <button
          onClick={onCloseMobile}
          className="lg:hidden p-1 text-slate-400 hover:text-white"
          aria-label="Close navigation"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      <div className="px-4 py-2.5 border-b border-slate-800/60 flex items-center justify-between text-xs">
        <span className="text-slate-400">Live Telemetry</span>
        <span className="inline-flex items-center gap-1.5 font-medium">
          <span className={`w-2 h-2 rounded-full ${wsConnected ? "bg-emerald-400 animate-pulse" : "bg-slate-500"}`} />
          <span className={wsConnected ? "text-emerald-400" : "text-slate-400"}>
            {wsConnected ? "Stream Active" : "Reconnecting"}
          </span>
        </span>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1" aria-label="SOC Navigation">
        {NAV_ITEMS.map((item) => {
          const isActive = active === item.id;
          return (
            <button
              key={item.id}
              onClick={() => {
                onSelect(item.id);
                onCloseMobile();
              }}
              className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-sm font-medium transition-all ${
                isActive
                  ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 shadow-sm"
                  : "text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent"
              }`}
            >
              <span className="flex items-center gap-3">
                {item.icon}
                <span>{item.label}</span>
              </span>
              {item.id === "alerts" && unreadAlerts > 0 && (
                <span className="px-1.5 py-0.5 text-[10px] font-bold rounded-full bg-red-500 text-white">
                  {unreadAlerts}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="p-4 border-t border-slate-800/80 bg-[#060b14]/60">
        <div className="mb-3">
          <div className="text-xs font-semibold text-white truncate">{user.full_name}</div>
          <div className="text-[11px] text-slate-400 truncate">{user.email}</div>
          <span className="mt-1.5 inline-block px-2 py-0.5 rounded text-[10px] font-semibold tracking-wider bg-blue-500/15 text-blue-300 border border-blue-500/30">
            {user.role.replace("_", " ")}
          </span>
        </div>
        <button
          onClick={onLogout}
          className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg text-xs font-semibold text-slate-300 bg-slate-800/80 hover:bg-red-500/20 hover:text-red-300 border border-slate-700 hover:border-red-500/40 transition-colors"
        >
          <LogOut className="w-3.5 h-3.5" />
          Sign Out
        </button>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block shrink-0">{navContent}</aside>
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-black/70 backdrop-blur-sm" onClick={onCloseMobile} />
          <div className="relative z-10">{navContent}</div>
        </div>
      )}
    </>
  );
}
