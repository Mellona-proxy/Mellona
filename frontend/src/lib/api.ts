const BASE = '/api'

function getToken() {
  return localStorage.getItem('mellona_token') || ''
}

function authHeaders(): Record<string, string> {
  return {
    'Content-Type': 'application/json',
    'Authorization': `Bearer ${getToken()}`
  }
}

function handle401(): never {
  localStorage.removeItem('mellona_token')
  window.location.href = '/login'
  throw new Error('unauthorized')
}

function api<T>(url: string, init?: RequestInit, skip401 = false): Promise<T> {
  const method = init?.method || 'GET'
  if (import.meta.env.DEV) console.log(`[API] >>> ${method} ${url}`)
  return fetch(url, init)
    .then(async r => {
      const text = await r.text()
      if (import.meta.env.DEV) console.log(`[API] <<< ${r.status} ${url} body="${text.slice(0, 200)}"`)
      if (r.status === 401 && !skip401) handle401()
      if (!text) {
        // 204 No Content 是合法的空响应，不应视为错误
        if (r.status === 204) return undefined as T
        console.error(`[API] !!! EMPTY BODY from ${url}, status=${r.status}, content-type=${r.headers.get('content-type')}`)
        throw new Error(`服务器返回空响应 (${r.status})`)
      }
      try {
        const json = JSON.parse(text)
        if (json.code && json.message && !json.ok) {
          throw new Error(json.message)
        }
        return json as T
      } catch (e) {
        if (e instanceof SyntaxError) {
          console.error(`[API] !!! JSON.parse failed for ${url}, body="${text.slice(0, 200)}"`)
        }
        throw e
      }
    })
    .catch(err => {
      if (err instanceof TypeError && err.message === 'Failed to fetch') {
        throw new Error('无法连接到服务器，请检查后端是否运行')
      }
      throw err
    })
}

interface ApiOk { ok: boolean }
interface LoginRes { token?: string; error?: string }
interface ChangePwRes { ok?: boolean; error?: string }
interface CertEntry { id: number; domain: string; cert_path: string; key_path: string; expires_at: string | null; issuer: string | null; fingerprint: string | null; auto_renew: boolean; renew_before_days: number; created_at: string | null; challenge_type: string; revoked: boolean }
interface RealtimeStats {
  total_requests: number
  status_2xx: number
  status_4xx: number
  status_5xx: number
  bytes_sent: number
  bytes_received: number
  active_connections: number
}
interface HistoryPoint {
  time: string
  status_2xx: number
  status_4xx: number
  status_5xx: number
}
interface IssueRes { status: string; domain?: string; error?: string; message?: string }
interface CertStatusRes { status: string; reason?: string }
interface PagedResponse<T> { total: number; page: number; page_size: number; items: T[] }
interface ExportSetting { key: string; value: string }
interface ExportData { version: string; routes: RouteEntry[]; streams: StreamEntry[]; settings?: ExportSetting[] }
interface ImportRes { ok: boolean; routes_imported: number; routes_skipped: number; streams_imported: number; streams_skipped: number; settings_imported?: number; settings_skipped?: number }
interface SettingsRes { acme_email: string; acme_ca: string; default_site_type: string; default_site_value: string; trusted_proxies: string; cert_renew_before_days: number; api_port?: number }
interface RouteEntry {
  domain: string
  route_type: 'proxy' | 'redirect' | 'custom'
  upstream: string
  forward_scheme: string
  forward_domain: string
  redirect_status_code: number
  preserve_path: boolean
  custom_content: string
  custom_content_type: string
  custom_headers: string
  url_rewrite_pattern: string
  url_rewrite_replacement: string
  conditional_header_name: string
  conditional_header_value: string
  ssl_enabled: boolean
  force_https: boolean
  hsts: boolean
  hsts_subdomains: boolean
  hsts_preload: boolean
  cache_assets: boolean
  cache_ttl_seconds: number
  cache_path_prefixes: string[]
  min_http_version: string
  cert_path: string | null
  key_path: string | null
  ssl_cert_id: number | null
  ssl_verify: boolean
  enable_x_content_type_options: boolean
  enable_x_frame_options: boolean
  enable_referrer_policy: boolean
  lb_policy: string
  lb_weights: string
  circuit_breaker_enabled: boolean
  cb_window_secs: number
  cb_failure_percent: number
  cb_min_requests: number
  cb_recovery_secs: number
  slow_start_secs: number
  upstream_timeout_secs: number
  multi_backend: boolean
  grpc_enabled?: boolean
  enabled: boolean
  canary_enabled?: boolean
  canary_target_index?: number
  canary_start_percent?: number
  canary_end_percent?: number
  canary_duration_secs?: number
  canary_status?: string
  canary_error_threshold_percent?: number
  canary_min_requests?: number
  source?: string
  docker_container_id?: string | null
  locations?: LocationRule[]
}

interface LocationRule {
  id: number
  domain: string
  path_pattern: string
  match_type: 'prefix' | 'exact'
  action: 'redirect' | 'proxy' | 'rewrite' | 'inherit'
  redirect_url?: string | null
  redirect_status?: number
  upstream?: string | null
  rewrite_pattern?: string | null
  rewrite_replacement?: string | null
  enabled: boolean
  priority: number
  acl_overrides?: LocationAclRule[] | null
  group_overrides?: number[] | null
  cache_enabled?: boolean | null
  cache_ttl_seconds?: number | null
  created_at?: string | null
  updated_at?: string | null
}

interface LocationAclRule {
  id: number
  location_rule_id: number
  rule_type: string
  rule_id: number
  deny_action: string
}

interface CreateLocationRuleReq {
  path_pattern: string
  match_type?: 'prefix' | 'exact'
  action: 'redirect' | 'proxy' | 'rewrite' | 'inherit'
  redirect_url?: string | null
  redirect_status?: number
  upstream?: string | null
  rewrite_pattern?: string | null
  rewrite_replacement?: string | null
  enabled?: boolean
  priority?: number
  cache_enabled?: boolean | null
  cache_ttl_seconds?: number | null
}

type UpdateRouteReq = {
  route_type?: 'proxy' | 'redirect' | 'custom'
  upstream?: string
  forward_scheme?: string
  forward_domain?: string
  redirect_status_code?: number
  preserve_path?: boolean
  custom_content?: string
  custom_content_type?: string
  custom_headers?: string
  url_rewrite_pattern?: string
  url_rewrite_replacement?: string
  conditional_header_name?: string
  conditional_header_value?: string
  ssl_enabled?: boolean
  force_https?: boolean
  hsts?: boolean
  hsts_subdomains?: boolean
  hsts_preload?: boolean
  cache_assets?: boolean
  cache_ttl_seconds?: number
  cache_path_prefixes?: string[]
  min_http_version?: string
  cert_path?: string | null
  key_path?: string | null
  ssl_cert_id?: number | null
  ssl_verify?: boolean
  enable_x_content_type_options?: boolean
  enable_x_frame_options?: boolean
  enable_referrer_policy?: boolean
  lb_policy?: string
  lb_weights?: string
  circuit_breaker_enabled?: boolean
  cb_window_secs?: number
  cb_failure_percent?: number
  cb_min_requests?: number
  cb_recovery_secs?: number
  slow_start_secs?: number
  upstream_timeout_secs?: number
  multi_backend?: boolean
  grpc_enabled?: boolean
  enabled?: boolean
  canary_enabled?: boolean
  canary_target_index?: number
  canary_start_percent?: number
  canary_end_percent?: number
  canary_duration_secs?: number
  canary_status?: string
}

interface StreamEntry {
  name: string
  listen_port: number
  target_addr: string
  target_port: number
  protocol: string
  tls_enabled: boolean
  tls_mode: string
  cert_path: string | null
  key_path: string | null
  enabled: boolean
}

export const login = (password: string): Promise<LoginRes> =>
  api(`${BASE}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password })
  }, true)

export const changePassword = (oldPassword: string, password: string): Promise<ChangePwRes> =>
  api(`${BASE}/auth/change-password`, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify({ old_password: oldPassword, password })
  })

export const getRealtimeStats = (): Promise<RealtimeStats> =>
  api(`${BASE}/stats/realtime`, { headers: authHeaders() })

export const getHistoryStats = (): Promise<HistoryPoint[]> =>
  api(`${BASE}/stats/history`, { headers: authHeaders() })

export const getRoutes = (routeType?: string): Promise<PagedResponse<RouteEntry>> =>
  api(`${BASE}/routes?page_size=1000${routeType ? `&route_type=${routeType}` : ''}`, { headers: authHeaders() })

export const addRoute = (entry: RouteEntry): Promise<ApiOk> =>
  api(`${BASE}/routes`, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify(entry)
  })

export const updateRoute = (domain: string, req: UpdateRouteReq): Promise<ApiOk> =>
  api(`${BASE}/routes?domain=${encodeURIComponent(domain)}`, {
    method: 'PUT',
    headers: authHeaders(),
    body: JSON.stringify(req)
  })

export const deleteRoute = (domain: string): Promise<ApiOk> =>
  api(`${BASE}/routes?domain=${encodeURIComponent(domain)}`, {
    method: 'DELETE',
    headers: authHeaders()
  })

export interface DeclareRouteItem {
  domain: string
  route_type?: 'proxy' | 'redirect' | 'custom'
  upstream?: string
  port?: number
  scheme?: string
  forward_scheme?: string
  forward_domain?: string
  redirect_status_code?: number
  preserve_path?: boolean
  custom_content?: string
  custom_content_type?: string
  custom_status_code?: number
  custom_headers?: string
  ssl_enabled?: boolean
  force_https?: boolean
  hsts?: boolean
  ssl_verify?: boolean
  lb_policy?: string
  grpc_enabled?: boolean
  enabled?: boolean
  url_rewrite_pattern?: string
  url_rewrite_replacement?: string
  conditional_header_name?: string
  conditional_header_value?: string
  upstream_timeout_secs?: number
  cache_assets?: boolean
  cache_ttl_seconds?: number
  cache_path_prefixes?: string[]
  locations?: {
    path_pattern: string
    match_type?: string
    action: string
    redirect_url?: string
    redirect_status?: number
    upstream?: string
    rewrite_pattern?: string
    rewrite_replacement?: string
    enabled?: boolean
    priority?: number
  }[]
}

export interface DeclareRoutesRes {
  created: number
  updated: number
  errors: { domain: string; error: string; location?: string }[]
}

export const declareRoutes = (routes: DeclareRouteItem[]): Promise<DeclareRoutesRes> =>
  api(`${BASE}/routes/declare`, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify({ routes })
  })

// ── 金丝雀发布 API ──────────────────────────────────────────────────

interface CanaryStartReq {
  target_index: number
  start_percent?: number
  end_percent?: number
  duration_secs?: number
  error_threshold_percent?: number
  min_requests?: number
}

interface CanaryStatusRes {
  domain: string
  canary_enabled: boolean
  canary_status: string
  target_index: number
  start_percent: number
  end_percent: number
  duration_secs: number
  error_threshold_percent: number
  min_requests: number
  current_weight_percent: number
  is_complete: boolean
  target_error_rate: {
    total_requests: number
    error_rate_percent: number
  }
}

export const canaryStart = (domain: string, req: CanaryStartReq): Promise<ApiOk & { status: string }> =>
  api(`${BASE}/routes/${encodeURIComponent(domain)}/canary/start`, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify(req)
  })

export const canaryStop = (domain: string): Promise<ApiOk & { status: string }> =>
  api(`${BASE}/routes/${encodeURIComponent(domain)}/canary/stop`, {
    method: 'POST',
    headers: authHeaders()
  })

export const canaryRollback = (domain: string): Promise<ApiOk & { status: string }> =>
  api(`${BASE}/routes/${encodeURIComponent(domain)}/canary/rollback`, {
    method: 'POST',
    headers: authHeaders()
  })

export const canaryStatus = (domain: string): Promise<CanaryStatusRes> =>
  api(`${BASE}/routes/${encodeURIComponent(domain)}/canary/status`, { headers: authHeaders() })

export const getCerts = (): Promise<PagedResponse<CertEntry>> =>
  api(`${BASE}/certs?page_size=1000`, { headers: authHeaders() })

export const uploadCertFile = (domain: string, certFile: File, keyFile: File): Promise<ApiOk> => {
  const form = new FormData()
  form.append('domain', domain)
  form.append('cert', certFile)
  form.append('key', keyFile)
  return api(`${BASE}/certs/upload-file`, {
    method: 'POST',
    headers: { 'Authorization': `Bearer ${getToken()}` },
    body: form
  })
}

export const deleteCert = (domain: string): Promise<ApiOk> =>
  api(`${BASE}/certs?domain=${encodeURIComponent(domain)}`, {
    method: 'DELETE',
    headers: authHeaders()
  })

export const updateCert = (id: number, data: { auto_renew?: boolean; renew_before_days?: number }): Promise<ApiOk> =>
  api(`${BASE}/certs/${id}`, {
    method: 'PUT',
    headers: authHeaders(),
    body: JSON.stringify(data)
  })

export const downloadCert = (id: number): Promise<Blob> =>
  fetch(`${BASE}/certs/${id}`, {
    headers: { 'Authorization': `Bearer ${getToken()}` }
  }).then(async r => {
    if (!r.ok) throw new Error('下载失败')
    return r.blob()
  })

export const revokeCert = (id: number): Promise<{ ok: boolean; message?: string }> =>
  api(`${BASE}/certs/revoke`, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify({ id }),
  })

export const getSettings = (): Promise<SettingsRes> =>
  api(`${BASE}/settings`, { headers: authHeaders() })

export const updateSettings = (body: object): Promise<ApiOk> =>
  api(`${BASE}/settings`, {
    method: 'PUT',
    headers: authHeaders(),
    body: JSON.stringify(body)
  })

export const issueCert = (domain: string): Promise<IssueRes> =>
  api(`${BASE}/certs/issue`, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify({ domain })
  })

export const getCertStatus = (domain: string): Promise<CertStatusRes> =>
  api(`${BASE}/certs/status?domain=${encodeURIComponent(domain)}`, { headers: authHeaders() })

export const exportConfig = (): Promise<ExportData> =>
  api(`${BASE}/export`, { headers: authHeaders() })

export const exportDeclarative = (): Promise<{ routes: DeclareRouteItem[] }> =>
  api(`${BASE}/export/declarative`, { headers: authHeaders() })

export const importConfig = (data: ExportData, strategy?: string): Promise<ImportRes> =>
  api(`${BASE}/import`, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify({ data, strategy: strategy || 'skip' })
  })

export const getStreams = (): Promise<PagedResponse<StreamEntry>> =>
  api(`${BASE}/streams?page_size=1000`, { headers: authHeaders() })

export const addStream = (entry: StreamEntry): Promise<ApiOk> =>
  api(`${BASE}/streams`, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify(entry)
  })

export const updateStream = (name: string, entry: StreamEntry): Promise<ApiOk> =>
  api(`${BASE}/streams/${encodeURIComponent(name)}`, {
    method: 'PUT',
    headers: authHeaders(),
    body: JSON.stringify(entry)
  })

export const deleteStream = (name: string): Promise<ApiOk> =>
  api(`${BASE}/streams/${encodeURIComponent(name)}`, {
    method: 'DELETE',
    headers: authHeaders()
  })

interface AuditEntry {
  id: number
  action: string
  target: string
  detail: string
  ip: string
  created_at: string
}

interface AuditCleanupRes { ok: boolean; deleted: number }

export const getAudit = (params?: { category?: string; action?: string; page?: number; page_size?: number }): Promise<PagedResponse<AuditEntry>> => {
  const qs = new URLSearchParams()
  if (params?.category) qs.set('category', params.category)
  if (params?.action) qs.set('action', params.action)
  if (params?.page) qs.set('page', String(params.page))
  if (params?.page_size) qs.set('page_size', String(params.page_size))
  return api(`${BASE}/audit?${qs.toString()}`, { headers: authHeaders() })
}

export const cleanupAudit = (keepDays: number, category?: string): Promise<AuditCleanupRes> =>
  api(`${BASE}/audit/cleanup`, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify({ keep_days: keepDays, category })
  })

interface VersionInfo {
  version: string
  git_hash: string
  build_date: string
  full: string
}

export const getVersion = (): Promise<VersionInfo> =>
  api(`${BASE}/version`, { headers: authHeaders() })

interface AccessRule {
  id: number
  name: string
  rule_type: 'whitelist' | 'blacklist'
  source: 'manual' | 'geoip'
  cidr: string
  country_code?: string
  description: string
  enabled: boolean
  binding_count: number
}

interface AccessRuleRes { rules: AccessRule[] }
interface CreateAccessRuleRes { id: number }
interface UpdateAccessRuleRes { success: boolean }

interface BasicAuthRule {
  id: number
  name: string
  username: string
  enabled: boolean
  binding_count: number
}

interface BasicAuthRes { rules: BasicAuthRule[] }
interface CreateBasicAuthRes { id: number }
interface UpdateBasicAuthRes { success: boolean }

interface RateLimitRule {
  id: number
  name: string
  scope: 'ip' | 'domain'
  requests_per_minute: number
  burst: number
  enabled: boolean
  binding_count: number
}

interface RateLimitRes { rules: RateLimitRule[] }
interface CreateRateLimitRes { id: number }
interface UpdateRateLimitRes { success: boolean }

interface RuleGroupItem {
  id: number
  section: 'include' | 'exclude' | 'require'
  rule_type: 'ip_access' | 'basic_auth' | 'rate_limit'
  rule_id: number
}

interface RuleGroup {
  id: number
  name: string
  description: string
  deny_action: '403' | '444'
  enabled: boolean
  route_binding_count: number
  items: RuleGroupItem[]
}

interface RuleGroupListRes { groups: RuleGroup[] }
interface CreateRuleGroupRes { id: number }
interface UpdateRuleGroupRes { success: boolean }

interface RouteRuleGroup {
  id: number
  group_id: number
  group_name: string
}

interface RouteRuleGroupRes { bindings: RouteRuleGroup[] }

interface RouteAclRule {
  id: number
  domain: string
  rule_type: 'ip_access' | 'basic_auth' | 'rate_limit'
  rule_id: number
  deny_action: '403' | '444'
}

interface RouteAclRuleRes { rules: RouteAclRule[] }

export const getAccessRules = (source?: string): Promise<AccessRuleRes> => {
  const url = source ? `${BASE}/access-rules?source=${encodeURIComponent(source)}` : `${BASE}/access-rules`
  return api(url, { headers: authHeaders() })
}

export const addAccessRule = (rule: { name: string; rule_type: 'whitelist' | 'blacklist'; source?: 'manual' | 'geoip'; cidr: string; description?: string; enabled?: boolean }): Promise<CreateAccessRuleRes> =>
  api(`${BASE}/access-rules`, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify(rule)
  })

export const updateAccessRule = (id: number, rule: Partial<AccessRule>): Promise<UpdateAccessRuleRes> =>
  api(`${BASE}/access-rules/${id}`, {
    method: 'PUT',
    headers: authHeaders(),
    body: JSON.stringify(rule)
  })

export const deleteAccessRule = (id: number): Promise<UpdateAccessRuleRes> =>
  api(`${BASE}/access-rules/${id}`, {
    method: 'DELETE',
    headers: authHeaders()
  })

export const getBasicAuth = (): Promise<BasicAuthRes> =>
  api(`${BASE}/basic-auth`, { headers: authHeaders() })

export const addBasicAuth = (user: { name: string; username: string; password: string; enabled?: boolean }): Promise<CreateBasicAuthRes> =>
  api(`${BASE}/basic-auth`, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify(user)
  })

export const updateBasicAuth = (id: number, user: { name?: string; username?: string; password?: string; enabled?: boolean }): Promise<UpdateBasicAuthRes> =>
  api(`${BASE}/basic-auth/${id}`, {
    method: 'PUT',
    headers: authHeaders(),
    body: JSON.stringify(user)
  })

export const deleteBasicAuth = (id: number): Promise<UpdateBasicAuthRes> =>
  api(`${BASE}/basic-auth/${id}`, {
    method: 'DELETE',
    headers: authHeaders()
  })

export const getRateLimits = (): Promise<RateLimitRes> =>
  api(`${BASE}/rate-limits`, { headers: authHeaders() })

export const addRateLimit = (rule: { name: string; scope: 'ip' | 'domain'; requests_per_minute: number; burst: number; enabled?: boolean }): Promise<CreateRateLimitRes> =>
  api(`${BASE}/rate-limits`, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify(rule)
  })

export const updateRateLimit = (id: number, rule: Partial<RateLimitRule>): Promise<UpdateRateLimitRes> =>
  api(`${BASE}/rate-limits/${id}`, {
    method: 'PUT',
    headers: authHeaders(),
    body: JSON.stringify(rule)
  })

export const deleteRateLimit = (id: number): Promise<UpdateRateLimitRes> =>
  api(`${BASE}/rate-limits/${id}`, {
    method: 'DELETE',
    headers: authHeaders()
  })

export const getRuleGroups = (): Promise<RuleGroupListRes> =>
  api(`${BASE}/rule-groups`, { headers: authHeaders() })

export const addRuleGroup = (group: { name: string; description?: string; deny_action?: '403' | '444'; enabled?: boolean; items?: { section: 'include' | 'exclude' | 'require'; rule_type: 'ip_access' | 'basic_auth' | 'rate_limit'; rule_id: number }[] }): Promise<CreateRuleGroupRes> =>
  api(`${BASE}/rule-groups`, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify(group)
  })

export const updateRuleGroup = (id: number, group: { name?: string; description?: string; deny_action?: '403' | '444'; enabled?: boolean; items?: { section: 'include' | 'exclude' | 'require'; rule_type: 'ip_access' | 'basic_auth' | 'rate_limit'; rule_id: number }[] }): Promise<UpdateRuleGroupRes> =>
  api(`${BASE}/rule-groups/${id}`, {
    method: 'PUT',
    headers: authHeaders(),
    body: JSON.stringify(group)
  })

export const deleteRuleGroup = (id: number): Promise<UpdateRuleGroupRes> =>
  api(`${BASE}/rule-groups/${id}`, {
    method: 'DELETE',
    headers: authHeaders()
  })

export const getRouteRuleGroups = (domain: string): Promise<RouteRuleGroupRes> =>
  api(`${BASE}/route-rule-groups?domain=${encodeURIComponent(domain)}`, { headers: authHeaders() })

export const bindRouteRuleGroups = (domain: string, groupIds: number[]): Promise<UpdateRuleGroupRes> =>
  api(`${BASE}/route-rule-groups`, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify({ domain, group_ids: groupIds })
  })

export const getRouteAclRules = (domain?: string): Promise<RouteAclRuleRes> =>
  api(`${BASE}/route-acl-rules${domain ? `?domain=${encodeURIComponent(domain)}` : ''}`, { headers: authHeaders() })

export const bindRouteAclRule = (domain: string, rule: { rule_type: 'ip_access' | 'basic_auth' | 'rate_limit'; rule_id: number; deny_action?: '403' | '444' }): Promise<CreateAccessRuleRes> =>
  api(`${BASE}/route-acl-rules/${encodeURIComponent(domain)}`, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify(rule)
  })

export const updateRouteAclRules = (domain: string, rules: { rule_type: 'ip_access' | 'basic_auth' | 'rate_limit'; rule_id: number; deny_action?: '403' | '444' }[]): Promise<UpdateRuleGroupRes> =>
  api(`${BASE}/route-acl-rules/${encodeURIComponent(domain)}`, {
    method: 'PUT',
    headers: authHeaders(),
    body: JSON.stringify(rules)
  })

export const deleteRouteAclRule = (id: number): Promise<UpdateRuleGroupRes> =>
  api(`${BASE}/route-acl-rules/bind/${id}`, {
    method: 'DELETE',
    headers: authHeaders()
  })

interface GeoIpStatus {
  loaded: boolean
  path?: string
  size?: number
  modified?: string
}

interface GeoIpCountry {
  code: string
  name: string
}

interface GeoIpCountryRes {
  countries: GeoIpCountry[]
  total: number
}

interface GeoIpRule {
  id: number
  name: string
  rule_type: 'whitelist' | 'blacklist'
  country_code: string
  cidr_count: number
  description: string
  enabled: boolean
  binding_count: number
}

interface GeoIpRuleRes {
  rules: GeoIpRule[]
}

interface GeoIpImportRes {
  id: number
  cidrs: number
  updated?: boolean
}

export const getGeoIpStatus = (): Promise<GeoIpStatus> =>
  api(`${BASE}/geoip/status`, { headers: authHeaders() })

export const uploadGeoIpDb = (file: File): Promise<{ success: boolean; size: number }> => {
  const formData = new FormData()
  formData.append('file', file)
  return api(`${BASE}/geoip/upload`, {
    method: 'POST',
    headers: { 'Authorization': `Bearer ${getToken()}` },
    body: formData
  })
}

export const getGeoIpCountries = (): Promise<GeoIpCountryRes> =>
  api(`${BASE}/geoip/countries`, { headers: authHeaders() })

export const importGeoIpCountry = (data: { country_code: string; rule_type: 'whitelist' | 'blacklist'; name?: string }): Promise<GeoIpImportRes> =>
  api(`${BASE}/geoip/import`, {
    method: 'POST',
    headers: { ...authHeaders(), 'Content-Type': 'application/json' },
    body: JSON.stringify(data)
  })

export const getGeoIpRules = (): Promise<GeoIpRuleRes> =>
  api(`${BASE}/geoip/rules`, { headers: authHeaders() })

export const deleteGeoIpRule = (id: number): Promise<UpdateRuleGroupRes> =>
  api(`${BASE}/geoip/rules/${id}`, {
    method: 'DELETE',
    headers: authHeaders()
  })

interface LicenseKeyStatus {
  configured: boolean
  masked_key: string
  masked_account_id: string
  auto_update_days: number
  last_auto_update: string
}

export const getGeoIpLicenseKeyStatus = (): Promise<LicenseKeyStatus> =>
  api(`${BASE}/geoip/license-key`, { headers: authHeaders() })

export const saveGeoIpLicenseKey = (account_id: string, license_key: string, auto_update_days?: number): Promise<{ success: boolean }> =>
  api(`${BASE}/geoip/license-key`, {
    method: 'POST',
    headers: { ...authHeaders(), 'Content-Type': 'application/json' },
    body: JSON.stringify({ account_id, license_key, auto_update_days })
  })

export const downloadGeoIpFromApi = (): Promise<{ success: boolean; size: number }> =>
  api(`${BASE}/geoip/download`, {
    method: 'POST',
    headers: authHeaders()
  })

interface DnsProviderType {
  id: string
  name: string
  credentials_format: Record<string, string>
}

interface DnsProviderTypeRes {
  items: DnsProviderType[]
}

interface DnsProvider {
  id: number
  provider: string
  name: string
  enabled: boolean
  created_at: string
  updated_at: string
}

interface DnsProviderRes {
  items: DnsProvider[]
}

interface CreateDnsProviderRes {
  id: number
  message: string
}

interface UpdateDnsProviderRes {
  message: string
}

interface DdnsTask {
  id: number
  name: string
  dns_provider_id: number
  domains: string
  record_type: 'A' | 'AAAA'
  ip_source: 'interface' | 'auto' | 'manual'
  ip_detect_url: string
  manual_ip: string
  ttl: number
  check_interval: number
  last_ip: string
  last_check_at: string | null
  last_update_at: string | null
  last_result: string | null
  enabled: boolean
  created_at: string
  updated_at: string
}

interface DdnsTaskRes {
  items: DdnsTask[]
}

interface CreateDdnsTaskRes {
  id: number
  message: string
}

interface UpdateDdnsTaskRes {
  message: string
}

interface IssueDnsRes {
  status: string
  domain?: string
  challenge_type?: string
  message?: string
  error?: string
}

export const getDnsProviders = (): Promise<DnsProviderRes> =>
  api(`${BASE}/dns-providers`, { headers: authHeaders() })

export const getDnsProviderTypes = (): Promise<DnsProviderTypeRes> =>
  api(`${BASE}/dns-providers/types`, { headers: authHeaders() })

export const addDnsProvider = (data: { provider: string; name: string; credentials: string; enabled?: boolean }): Promise<CreateDnsProviderRes> =>
  api(`${BASE}/dns-providers`, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify(data)
  })

export const updateDnsProvider = (id: number, data: { name?: string; credentials?: string; enabled?: boolean }): Promise<UpdateDnsProviderRes> =>
  api(`${BASE}/dns-providers/${id}`, {
    method: 'PUT',
    headers: authHeaders(),
    body: JSON.stringify(data)
  })

export const deleteDnsProvider = (id: number): Promise<UpdateDnsProviderRes> =>
  api(`${BASE}/dns-providers/${id}`, {
    method: 'DELETE',
    headers: authHeaders()
  })

export const getDdnsTasks = (): Promise<DdnsTaskRes> =>
  api(`${BASE}/ddns`, { headers: authHeaders() })

export const addDdnsTask = (data: { name: string; dns_provider_id: number; domains: string; record_type?: string; ip_source?: string; ip_detect_url?: string; manual_ip?: string; ttl?: number; check_interval?: number; enabled?: boolean }): Promise<CreateDdnsTaskRes> =>
  api(`${BASE}/ddns`, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify(data)
  })

export const updateDdnsTask = (id: number, data: Partial<Omit<DdnsTask, 'id' | 'created_at' | 'updated_at'>>): Promise<UpdateDdnsTaskRes> =>
  api(`${BASE}/ddns/${id}`, {
    method: 'PUT',
    headers: authHeaders(),
    body: JSON.stringify(data)
  })

export const deleteDdnsTask = (id: number): Promise<UpdateDdnsTaskRes> =>
  api(`${BASE}/ddns/${id}`, {
    method: 'DELETE',
    headers: authHeaders()
  })

interface DetectedIp {
  ip: string
  interface: string
  is_public: boolean
}

interface DetectIpRes {
  ip_source: string
  record_type: string
  ips: DetectedIp[]
}

export const detectDdnsIp = (params: { ip_source: string; record_type?: string; interface?: string; ip_detect_url?: string }): Promise<DetectIpRes> => {
  const query = new URLSearchParams()
  query.set('ip_source', params.ip_source)
  if (params.record_type) query.set('record_type', params.record_type)
  if (params.interface) query.set('interface', params.interface)
  if (params.ip_detect_url) query.set('ip_detect_url', params.ip_detect_url)
  return api(`${BASE}/ddns/detect-ip?${query.toString()}`, { headers: authHeaders() })
}

export const triggerDdnsTask = (id: number): Promise<UpdateDdnsTaskRes> =>
  api(`${BASE}/ddns/${id}/trigger`, {
    method: 'POST',
    headers: authHeaders()
  })

export const issueCertDns = (domain: string, dnsProviderId: number): Promise<IssueDnsRes> =>
  api(`${BASE}/certs/issue-dns`, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify({ domain, dns_provider_id: dnsProviderId })
  })

// ==================== 通知 ====================

export interface NotificationChannel {
  id: number
  name: string
  channel_type: 'email' | 'webhook'
  config: string
  enabled: boolean
  created_at: string
  updated_at: string
}

export interface NotificationRule {
  id: number
  name: string
  event_type: string
  channel_id: number
  enabled: boolean
  debounce_secs: number
  created_at: string
}

export interface NotificationEventType {
  name: string
  label: string
}

export const getNotificationChannels = (): Promise<NotificationChannel[]> =>
  api(`${BASE}/notification/channels`, { headers: authHeaders() })

export const createNotificationChannel = (data: { name: string; channel_type: string; config: string; enabled?: boolean }): Promise<{ id: number }> =>
  api(`${BASE}/notification/channels`, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify(data)
  })

export const updateNotificationChannel = (id: number, data: { name: string; channel_type: string; config: string; enabled?: boolean }): Promise<{ ok: boolean }> =>
  api(`${BASE}/notification/channels/${id}`, {
    method: 'PUT',
    headers: authHeaders(),
    body: JSON.stringify(data)
  })

export const deleteNotificationChannel = (id: number): Promise<{ ok: boolean }> =>
  api(`${BASE}/notification/channels/${id}`, {
    method: 'DELETE',
    headers: authHeaders()
  })

export const testNotificationChannel = (id: number): Promise<{ ok?: boolean; error?: string }> =>
  api(`${BASE}/notification/channels/${id}/test`, {
    method: 'POST',
    headers: authHeaders()
  })

export const getNotificationRules = (): Promise<NotificationRule[]> =>
  api(`${BASE}/notification/rules`, { headers: authHeaders() })

export const createNotificationRule = (data: { name: string; event_type: string; channel_id: number; enabled?: boolean; debounce_secs?: number }): Promise<{ id: number }> =>
  api(`${BASE}/notification/rules`, {
    method: 'POST',
    headers: authHeaders(),
    body: JSON.stringify(data)
  })

export const updateNotificationRule = (id: number, data: { enabled?: boolean; debounce_secs?: number }): Promise<{ ok: boolean }> =>
  api(`${BASE}/notification/rules/${id}`, {
    method: 'PUT',
    headers: authHeaders(),
    body: JSON.stringify(data)
  })

export const deleteNotificationRule = (id: number): Promise<{ ok: boolean }> =>
  api(`${BASE}/notification/rules/${id}`, {
    method: 'DELETE',
    headers: authHeaders()
  })

export const getNotificationEventTypes = (): Promise<NotificationEventType[]> =>
  api(`${BASE}/notification/event-types`, { headers: authHeaders() })

// ==================== 通知历史 & 死信 ====================

interface NotificationHistoryEntry {
  id: number
  event_type: string
  target: string
  detail: string | null
  idempotency_key: string
  status: string
  attempt_count: number
  max_attempts: number
  next_attempt_at: string | null
  last_error: string | null
  created_at: string
  delivered_at: string | null
}

interface NotificationHistoryRes {
  items: NotificationHistoryEntry[]
  total: number
  page: number
  page_size: number
}

export const getNotificationHistory = (params?: { status?: string; event_type?: string; page?: number; page_size?: number }): Promise<NotificationHistoryRes> => {
  const qs = new URLSearchParams()
  if (params?.status) qs.set('status', params.status)
  if (params?.event_type) qs.set('event_type', params.event_type)
  if (params?.page) qs.set('page', String(params.page))
  if (params?.page_size) qs.set('page_size', String(params.page_size))
  const query = qs.toString()
  return api(`${BASE}/notification/history${query ? '?' + query : ''}`, { headers: authHeaders() })
}

export const retryDeadNotification = (id: number): Promise<{ ok: boolean }> =>
  api(`${BASE}/notification/dead/${id}/retry`, {
    method: 'POST',
    headers: authHeaders()
  })

export const deleteDeadNotification = (id: number): Promise<{ ok: boolean }> =>
  api(`${BASE}/notification/dead/${id}`, {
    method: 'DELETE',
    headers: authHeaders()
  })

interface RouteStats {
  requests: number
  errors: number
  avg_latency_ms: number
  error_rate: number
  bytes_sent: number
  bytes_received: number
}

export const getRouteStats = (domain: string): Promise<RouteStats> =>
  api(`${BASE}/routes/${encodeURIComponent(domain)}/stats`, { headers: authHeaders() })

// Location 规则 API
export const getLocationRules = (domain?: string): Promise<{ rules: LocationRule[] }> =>
  api(`${BASE}/location-rules${domain ? `?domain=${encodeURIComponent(domain)}` : ''}`, { headers: authHeaders() })

export const createLocationRule = (domain: string, rule: CreateLocationRuleReq): Promise<{ id: number }> =>
  api(`${BASE}/location-rules`, {
    method: 'POST',
    headers: { ...authHeaders(), 'Content-Type': 'application/json' },
    body: JSON.stringify({ ...rule, domain }),
  })

export const updateLocationRule = (id: number, domain: string, rule: CreateLocationRuleReq): Promise<{ success: boolean }> =>
  api(`${BASE}/location-rules/${id}`, {
    method: 'PUT',
    headers: { ...authHeaders(), 'Content-Type': 'application/json' },
    body: JSON.stringify({ ...rule, domain }),
  })

export const deleteLocationRule = (id: number): Promise<{ success: boolean }> =>
  api(`${BASE}/location-rules/${id}`, {
    method: 'DELETE',
    headers: authHeaders(),
  })

// Location ACL 规则 API
export const getLocationAclRules = (locationRuleId: number): Promise<{ rules: LocationAclRule[] }> =>
  api(`${BASE}/location-acl-rules?location_rule_id=${locationRuleId}`, { headers: authHeaders() })

export const bindLocationAclRule = (locationRuleId: number, ruleType: string, ruleId: number, denyAction?: string): Promise<{ id: number }> =>
  api(`${BASE}/location-acl-rules`, {
    method: 'POST',
    headers: { ...authHeaders(), 'Content-Type': 'application/json' },
    body: JSON.stringify({ location_rule_id: locationRuleId, rule_type: ruleType, rule_id: ruleId, deny_action: denyAction || '444' }),
  })

export const unbindLocationAclRule = (id: number): Promise<{ success: boolean }> =>
  api(`${BASE}/location-acl-rules/${id}`, {
    method: 'DELETE',
    headers: authHeaders(),
  })

export const replaceLocationAcl = (
  locationRuleId: number,
  mode: 'rule' | 'group' | 'inherit',
  opts?: { ruleType?: string; ruleId?: number; denyAction?: string; groupIds?: number[] }
): Promise<{ success: boolean }> =>
  api(`${BASE}/location-acl-rules`, {
    method: 'PUT',
    headers: { ...authHeaders(), 'Content-Type': 'application/json' },
    body: JSON.stringify({
      location_rule_id: locationRuleId,
      rule: mode === 'rule' && opts?.ruleId ? { location_rule_id: locationRuleId, rule_type: opts.ruleType, rule_id: opts.ruleId, deny_action: opts.denyAction || '444' } : null,
      group_ids: mode === 'group' ? (opts?.groupIds || []) : null,
    }),
  })

export const getLocationRuleGroups = (locationRuleId: number): Promise<{ bindings: Array<{ id: number; location_rule_id: number; group_id: number }> }> =>
  api(`${BASE}/location-rule-groups?location_rule_id=${locationRuleId}`, { headers: authHeaders() })

export const setLocationRuleGroups = (locationRuleId: number, groupIds: number[]): Promise<{ success: boolean }> =>
  api(`${BASE}/location-rule-groups`, {
    method: 'POST',
    headers: { ...authHeaders(), 'Content-Type': 'application/json' },
    body: JSON.stringify({ location_rule_id: locationRuleId, group_ids: groupIds }),
  })

export type { RouteEntry, StreamEntry, CertEntry, UpdateRouteReq, PagedResponse, ExportData, SettingsRes, RealtimeStats, HistoryPoint, AuditEntry, VersionInfo, AccessRule, BasicAuthRule, RateLimitRule, RuleGroup, RuleGroupItem, RouteRuleGroup, RouteAclRule, GeoIpStatus, GeoIpCountry, GeoIpRule, DnsProvider, DnsProviderType, DdnsTask, DetectedIp, DetectIpRes, CanaryStartReq, CanaryStatusRes, NotificationHistoryEntry, RouteStats, LocationRule, CreateLocationRuleReq, LocationAclRule }
