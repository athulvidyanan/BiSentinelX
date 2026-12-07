export type UserRole = "ADMINISTRATOR" | "SECURITY_ANALYST" | "VIEWER";
export type IncidentStatus = "New" | "Acknowledged" | "Investigating" | "Resolved";

export type NavSection =
  | "overview"
  | "events"
  | "threat-detection"
  | "alerts"
  | "incidents"
  | "logs"
  | "analytics"
  | "reports"
  | "rules"
  | "settings";

export interface User {
  id: number;
  email: string;
  full_name: string;
  role: UserRole;
  is_active: boolean;
  created_at: string;
  last_login?: string | null;
}

export interface SecurityEvent {
  id: number;
  event_uid: string;
  event_hash: string;
  timestamp: string;
  ingested_at: string;
  source_type: string;
  category: string;
  action: string;
  outcome: string;
  severity: string;
  source_ip?: string | null;
  destination_ip?: string | null;
  username?: string | null;
  target_resource?: string | null;
  database_name?: string | null;
  table_name?: string | null;
  query_text?: string | null;
  bytes_transferred: number;
  rows_affected: number;
  message: string;
  risk_score: number;
  risk_level: "Critical" | "High" | "Medium" | "Low";
  risk_reasons: string[];
  matched_rules: string[];
  is_simulated: boolean;
  indexed_in_es: boolean;
}

export interface PaginatedEvents {
  items: SecurityEvent[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface DetectionRule {
  id: number;
  rule_code: string;
  name: string;
  description: string;
  category: string;
  severity: "critical" | "high" | "medium" | "low";
  enabled: boolean;
  threshold_value: number;
  window_minutes: number;
  risk_weight: number;
  config_json: Record<string, unknown>;
  updated_at: string;
}

export interface IncidentNote {
  id: number;
  incident_id?: number | null;
  alert_id?: number | null;
  author_email: string;
  author_role: string;
  note_type: string;
  content: string;
  created_at: string;
}

export interface AlertItem {
  id: number;
  alert_uid: string;
  title: string;
  description: string;
  rule_code: string;
  severity: string;
  risk_score: number;
  risk_level: string;
  reasons: string[];
  status: IncidentStatus;
  source_ip?: string | null;
  username?: string | null;
  target_resource?: string | null;
  event_id: number;
  incident_id?: number | null;
  acknowledged_by?: string | null;
  is_simulated: boolean;
  created_at: string;
  updated_at: string;
  resolved_at?: string | null;
}

export interface AlertDetail extends AlertItem {
  event?: SecurityEvent | null;
  related_events: SecurityEvent[];
  notes: IncidentNote[];
}

export interface Incident {
  id: number;
  incident_uid: string;
  title: string;
  summary: string;
  severity: string;
  risk_score: number;
  status: IncidentStatus;
  category: string;
  source_ip?: string | null;
  affected_user?: string | null;
  target_resource?: string | null;
  primary_event_id?: number | null;
  assigned_to_id?: number | null;
  remediation_actions?: string | null;
  is_simulated: boolean;
  created_at: string;
  updated_at: string;
  resolved_at?: string | null;
}

export interface IncidentDetail extends Incident {
  primary_event?: SecurityEvent | null;
  associated_events: SecurityEvent[];
  alerts: AlertItem[];
  notes: IncidentNote[];
}

export interface DashboardSummary {
  total_security_events: number;
  total_incidents: number;
  active_incidents: number;
  critical_alerts: number;
  high_risk_activities: number;
  failed_login_attempts: number;
  suspicious_ip_count: number;
  database_access_violations: number;
  resolved_incidents: number;
  simulated_events: number;
  mean_risk_score: number;
}

export interface AnalyticsSeries {
  event_timeline: Array<{ time: string; total: number; high_risk: number; critical: number }>;
  severity_distribution: Array<{ name: string; value: number }>;
  category_distribution: Array<{ category: string; count: number }>;
  login_comparison: Array<{ time: string; success: number; failure: number }>;
  top_suspicious_ips: Array<{ ip: string; events: number; max_risk: number; alerts: number }>;
  targeted_users: Array<{ username: string; events: number; risk_events: number; max_risk: number }>;
  incident_resolution_trends: Array<{ date: string; opened: number; resolved: number }>;
  database_activity: Array<{ target: string; queries: number; violations: number; mb_transferred: number }>;
  resolution_time_stats: {
    resolved_count: number;
    avg_minutes: number;
    min_minutes: number;
    max_minutes: number;
  };
}

export interface IntegrationStatus {
  name: string;
  enabled: boolean;
  status: "Connected" | "Not Connected";
  endpoint?: string | null;
  details: string;
}

export interface AuditLog {
  id: number;
  actor_email: string;
  actor_role: string;
  action: string;
  resource_type: string;
  resource_id?: string | null;
  details?: Record<string, unknown> | null;
  ip_address?: string | null;
  created_at: string;
}

export interface IngestSummary {
  processed: number;
  duplicates_skipped: number;
  invalid_records: number;
  alerts_generated: number;
  incidents_created: number;
  errors: string[];
}
