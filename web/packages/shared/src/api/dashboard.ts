import { client } from './client'
import type { ApiResponse } from '../types'

export interface NameValue {
  name: string
  value: number
}

export interface TrendPoint {
  date: string
  success: number
  failed: number
}

export interface SecurityEvent {
  time: string
  event_type: string
  actor: string
  actor_id?: string
  ip: string
}

// Portal launches and issued tokens are counted apart; value is their sum.
export interface AppUsage extends NameValue {
  launches?: number
  issued?: number
}

export interface LoginFailures {
  reasons: NameValue[]
  // Empty unless details_visible: they need the audit.read permission.
  accounts: NameValue[]
  ips: NameValue[]
  details_visible: boolean
}

export interface DashboardHealth {
  license_state: string
  license_expires_at: string | null
  oidc_key_expires_at: string | null
  saml_cert_expires_at: string | null
  mail_enabled: boolean | null
}

// Optional fields are absent while an older server is still answering during a
// rolling upgrade.
export interface DashboardOverview {
  counts: {
    users: number
    users_active: number
    apps: number
    apps_by_protocol: NameValue[]
    orgs: number
    groups: number
    identity_sources: number
    active_sessions: number
    mfa_enrolled: number
    mfa_coverage: number
    new_users: number
  }
  auth: {
    today_logins: number
    login_success: number
    login_failed: number
    success_rate: number
    dau: number
    wau: number
    mau: number
    active_users?: number
    previous?: {
      login_success: number
      login_failed: number
      success_rate: number
      active_users: number
    }
  }
  login_trend: TrendPoint[]
  auth_methods: NameValue[]
  top_apps: AppUsage[]
  geo_top: NameValue[]
  security: {
    risk_events: number
    locked_users: number
    token_reuse: number
    super_admin_grants: number
    pii_views: number
    recent: SecurityEvent[]
  }
  login_by_hour?: { hour: number; success: number }[]
  login_failures?: LoginFailures
  mfa_methods?: NameValue[]
  dormant?: { days: number; users: number; apps: number; apps_unobserved: number }
  todo?: { access_requests: number; offboardings: number }
  health?: DashboardHealth
  range_days: number
  timezone?: string
  generated_at: string
}

export const dashboardApi = {
  overview: (params?: { range?: number; tz?: string; tenant_id?: string }) =>
    client
      .get<ApiResponse<DashboardOverview>>('/dashboard/overview', { params })
      .then((r) => r.data.data),
  // Same-origin link; the browser sends the console session cookie. Used as an
  // <a href> so the CSV streams straight to a file download.
  exportHref: (range: number) => `/api/v1/console/dashboard/export?range=${range}`,
}
