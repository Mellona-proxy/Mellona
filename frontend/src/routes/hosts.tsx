import { createFileRoute } from '@tanstack/react-router'
import { useEffect, useState, useRef, useCallback, Fragment } from 'react'
import { getRoutes, addRoute, updateRoute, deleteRoute, issueCert, issueCertDns, canaryStart, canaryStop, canaryRollback, canaryStatus, getRouteStats, getLocationRules, updateLocationRule, deleteLocationRule, getLocationAclRules, replaceLocationAcl, getAccessRules, getBasicAuth, getRateLimits, getRuleGroups, getLocationRuleGroups, declareRoutes, exportDeclarative } from '@/lib/api'
import type { RouteEntry, UpdateRouteReq, CanaryStatusRes, RouteStats, LocationRule, AccessRule, BasicAuthRule, RateLimitRule, RuleGroup, DeclareRouteItem } from '@/lib/api'
import { CertSelector } from '@/components/cert-selector'
import type { SslMode } from '@/components/cert-selector'
import { SecurityOptions, defaultSecurityOptions, routeEntryToSecurityOptions } from '@/components/security-options'
import { waitForCert, issueAndWait } from '@/lib/cert-utils'
import { useCertData } from '@/lib/use-cert-data'
import type { SecurityOptionsState } from '@/components/security-options'
import { AclBinding, defaultAclBinding, saveAclBinding } from '@/components/acl-binding'
import type { AclBindingState } from '@/components/acl-binding'
import { LocationRules } from '@/components/location-rules'
import { TabbedFormDialog } from '@/components/form-dialog'
import { useI18n } from '@/i18n'
import { useAcmeEmailGuard } from '@/hooks/useAcmeEmailGuard'
import { StatusDot } from '@/components/status-dot'
import { DeclareImportDialog } from '@/components/declare-import-dialog'
import { toast } from 'sonner'

export const Route = createFileRoute('/hosts')({
  component: Hosts,
})

function Hosts() {
  const { t } = useI18n()

  function formatBytes(bytes: number): string {
    if (bytes === 0) return '0 B'
    const units = ['B', 'KB', 'MB', 'GB', 'TB']
    const i = Math.floor(Math.log(bytes) / Math.log(1024))
    return (bytes / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 1) + ' ' + units[i]
  }

  const [hosts, setHosts] = useState<RouteEntry[]>([])
  const { certs, dnsProviders, refreshCerts } = useCertData()
  const [loadError, setLoadError] = useState('')
  const [addMode, setAddMode] = useState<'single' | 'multi' | null>(null)
  const [domain, setDomain] = useState('')
  const [upstream, setUpstream] = useState('')
  const [upstreamProto, setUpstreamProto] = useState('http')
  const [addSec, setAddSec] = useState<SecurityOptionsState>(defaultSecurityOptions())
  const [sslMode, setSslMode] = useState<SslMode>('issue')
  const [selectedCertDomain, setSelectedCertDomain] = useState('')
  const [selectedDnsProviderId, setSelectedDnsProviderId] = useState(0)
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null)
  const [editTarget, setEditTarget] = useState<RouteEntry | null>(null)
  const [editUpstream, setEditUpstream] = useState('')
  const [editUpstreamProto, setEditUpstreamProto] = useState('http')
  const [editSslMode, setEditSslMode] = useState<SslMode>('issue')
  const [editSelectedCertDomain, setEditSelectedCertDomain] = useState('')
  const [editSelectedDnsProviderId, setEditSelectedDnsProviderId] = useState(0)
  const [editSubmitting, setEditSubmitting] = useState(false)
  const [editMessage, setEditMessage] = useState('')
  const [editAcl, setEditAcl] = useState<AclBindingState>(defaultAclBinding())
  const [addSubmitting, setAddSubmitting] = useState(false)
  const [addMessage, setAddMessage] = useState('')
  const [addAcl, setAddAcl] = useState<AclBindingState>(defaultAclBinding())
  // 声明式导入
  const [declareOpen, setDeclareOpen] = useState(false)
  const [addLbPolicy, setAddLbPolicy] = useState('random')
  const [addLbWeights, setAddLbWeights] = useState('')
  const [addCbEnabled, setAddCbEnabled] = useState(true)
  const [addCbWindow, setAddCbWindow] = useState(30)
  const [addCbFailurePercent, setAddCbFailurePercent] = useState(50)
  const [addCbMinRequests, setAddCbMinRequests] = useState(5)
  const [addCbRecoverySecs, setAddCbRecoverySecs] = useState(30)
  const [addSlowStartSecs, setAddSlowStartSecs] = useState(30)
  const [addUpstreamTimeout, setAddUpstreamTimeout] = useState(0)
  const [addMultiUpstream, setAddMultiUpstream] = useState('')
  const [addCacheTtl, setAddCacheTtl] = useState(86400)
  const [addCachePathPrefixes, setAddCachePathPrefixes] = useState('')
  const [addCacheAssets, setAddCacheAssets] = useState(false)
  const [addGrpcEnabled, setAddGrpcEnabled] = useState(false)



  // 子路由展开状态
  const [expandedDomains, setExpandedDomains] = useState<Set<string>>(new Set())
  const [locationMap, setLocationMap] = useState<Record<string, LocationRule[]>>({})
  // 子路由行内展开：编辑或ACL（互斥，同时只展开一个）
  const [locInlineEdit, setLocInlineEdit] = useState<number | null>(null) // location rule id
  const [locInlineAcl, setLocInlineAcl] = useState<number | null>(null) // location rule id
  // 子路由编辑表单
  const [locEditForm, setLocEditForm] = useState({
    path_pattern: '', match_type: 'prefix' as 'prefix' | 'exact', action: 'redirect' as 'redirect' | 'proxy' | 'rewrite' | 'inherit',
    redirect_url: '', redirect_status: 301, upstream: '', rewrite_pattern: '', rewrite_replacement: '', enabled: true, priority: 0,
  })
  const [locEditSaving, setLocEditSaving] = useState(false)
  // 子路由 ACL（单行展开模式）
  const [locAclMode, setLocAclMode] = useState<'rule' | 'group'>('rule')
  const [locAclRuleType, setLocAclRuleType] = useState<'ip_access' | 'basic_auth' | 'rate_limit'>('ip_access')
  const [locAclRuleId, setLocAclRuleId] = useState(0)
  const [locAclDenyAction, setLocAclDenyAction] = useState<'403' | '444'>('444')
  const [locAclGroupIds, setLocAclGroupIds] = useState<number[]>([])
  const [locAclSaving, setLocAclSaving] = useState(false)
  const [locAclRules, setLocAclRules] = useState<{ ip: AccessRule[], auth: BasicAuthRule[], rate: RateLimitRule[] }>({ ip: [], auth: [], rate: [] })
  const [locAclGroups, setLocAclGroups] = useState<RuleGroup[]>([])

  const [editLbPolicy, setEditLbPolicy] = useState('random')
  const [editLbWeights, setEditLbWeights] = useState('')
  const [editCbEnabled, setEditCbEnabled] = useState(true)
  const [editCbWindow, setEditCbWindow] = useState(30)
  const [editCbFailurePercent, setEditCbFailurePercent] = useState(50)
  const [editCbMinRequests, setEditCbMinRequests] = useState(5)
  const [editCbRecoverySecs, setEditCbRecoverySecs] = useState(30)
  const [editSlowStartSecs, setEditSlowStartSecs] = useState(30)
  const [editUpstreamTimeout, setEditUpstreamTimeout] = useState(0)
  const [editMultiBackend, setEditMultiBackend] = useState(false)
  const [editMultiUpstream, setEditMultiUpstream] = useState('')
  const [editCacheTtl, setEditCacheTtl] = useState(86400)
  const [editCachePathPrefixes, setEditCachePathPrefixes] = useState('')
  const [editGrpcEnabled, setEditGrpcEnabled] = useState(false)

  // 金丝雀发布状态
  const [canaryDomain, setCanaryDomain] = useState<string | null>(null)
  const [canaryDetail, setCanaryDetail] = useState<CanaryStatusRes | null>(null)
  const [canaryTargetIdx, setCanaryTargetIdx] = useState(0)
  const [canaryStartPct, setCanaryStartPct] = useState(5)
  const [canaryEndPct, setCanaryEndPct] = useState(100)
  const [canaryDuration, setCanaryDuration] = useState(600)
  const [canaryErrorThreshold, setCanaryErrorThreshold] = useState(5)
  const [canaryMinRequests, setCanaryMinRequests] = useState(3)
  const [canarySubmitting, setCanarySubmitting] = useState(false)
  const [canaryMessage, setCanaryMessage] = useState('')

  // 路由状态弹窗
  const [statsDomain, setStatsDomain] = useState<string | null>(null)
  const [statsData, setStatsData] = useState<RouteStats | null>(null)
  const statsTimerRef = useRef<ReturnType<typeof setInterval> | null>(null)

  const { checkAcmeEmail, AcmeEmailDialog } = useAcmeEmailGuard()

  async function fetchHosts() {
    try {
      const data = await getRoutes('proxy')
      setHosts(data.items || [])
      setLoadError('')
      // 同步更新 locationMap（从 RouteEntry.locations 字段）
      const newMap: Record<string, LocationRule[]> = {}
      for (const h of data.items || []) {
        if (h.locations && h.locations.length > 0) {
          newMap[h.domain] = h.locations
        }
      }
      setLocationMap(newMap)
    } catch (err: any) {
      setLoadError(err.message)
    }
  }

  // 展开/折叠子路由
  async function toggleLocations(domain: string) {
    setExpandedDomains(prev => {
      const next = new Set(prev)
      if (next.has(domain)) {
        next.delete(domain)
      } else {
        next.add(domain)
        // 如果 locationMap 中没有该域名的数据，从 API 加载
        if (!locationMap[domain]) {
          getLocationRules(domain).then(res => {
            setLocationMap(m => ({ ...m, [domain]: res.rules || [] }))
          }).catch(() => {})
        }
      }
      return next
    })
  }

  // 子路由操作：停用/启用
  async function handleLocationToggle(loc: LocationRule) {
    try {
      await updateLocationRule(loc.id, loc.domain, {
        path_pattern: loc.path_pattern,
        match_type: loc.match_type,
        action: loc.action,
        redirect_url: loc.redirect_url,
        redirect_status: loc.redirect_status,
        upstream: loc.upstream,
        rewrite_pattern: loc.rewrite_pattern,
        rewrite_replacement: loc.rewrite_replacement,
        enabled: !loc.enabled,
        priority: loc.priority,
      })
      // 刷新该域名的子路由
      const res = await getLocationRules(loc.domain)
      setLocationMap(m => ({ ...m, [loc.domain]: res.rules || [] }))
      fetchHosts()
    } catch (e: any) {
      toast.error(e.message || t('common.saveFailed'))
    }
  }

  // 子路由操作：删除
  async function handleLocationDelete(loc: LocationRule) {
    if (!confirm(t('locationRules.confirmDelete'))) return
    try {
      await deleteLocationRule(loc.id)
      const res = await getLocationRules(loc.domain)
      setLocationMap(m => ({ ...m, [loc.domain]: res.rules || [] }))
      fetchHosts()
    } catch (e: any) {
      toast.error(e.message || t('common.saveFailed'))
    }
  }

  // 子路由行内编辑
  function openLocInlineEdit(loc: LocationRule) {
    setLocInlineAcl(null)
    setLocInlineEdit(loc.id)
    setLocEditForm({
      path_pattern: loc.path_pattern, match_type: loc.match_type, action: loc.action,
      redirect_url: loc.redirect_url || '', redirect_status: loc.redirect_status || 301,
      upstream: loc.upstream || '', rewrite_pattern: loc.rewrite_pattern || '',
      rewrite_replacement: loc.rewrite_replacement || '', enabled: loc.enabled, priority: loc.priority,
    })
  }

  async function handleLocEditSave(loc: LocationRule) {
    setLocEditSaving(true)
    try {
      await updateLocationRule(loc.id, loc.domain, locEditForm)
      setLocInlineEdit(null)
      const res = await getLocationRules(loc.domain)
      setLocationMap(m => ({ ...m, [loc.domain]: res.rules || [] }))
      fetchHosts()
    } catch (e: any) {
      toast.error(e.message || t('common.saveFailed'))
    } finally {
      setLocEditSaving(false)
    }
  }

  // 子路由行内 ACL
  async function openLocInlineAcl(loc: LocationRule) {
    setLocInlineEdit(null)
    setLocInlineAcl(loc.id)
    // 加载规则选项和规则组
    try {
      const [ipRes, authRes, rateRes, groupsRes, groupBindRes] = await Promise.all([
        getAccessRules().catch(() => ({ rules: [] as AccessRule[] })),
        getBasicAuth().catch(() => ({ rules: [] as BasicAuthRule[] })),
        getRateLimits().catch(() => ({ rules: [] as RateLimitRule[] })),
        getRuleGroups().catch(() => ({ groups: [] as RuleGroup[] })),
        getLocationRuleGroups(loc.id).catch(() => ({ bindings: [] as Array<{ id: number; location_rule_id: number; group_id: number }> })),
      ])
      setLocAclRules({ ip: ipRes.rules || [], auth: authRes.rules || [], rate: rateRes.rules || [] })
      setLocAclGroups(groupsRes.groups || [])
      const groupBindings = groupBindRes.bindings || []
      // 加载已有 ACL 绑定
      const bindRes = await getLocationAclRules(loc.id)
      const rules = bindRes.rules || []
      if (groupBindings.length > 0) {
        setLocAclMode('group')
        setLocAclGroupIds(groupBindings.map((b: any) => b.group_id))
        setLocAclRuleId(0)
      } else if (rules.length > 0) {
        const r = rules[0]
        setLocAclMode('rule')
        setLocAclRuleType(r.rule_type as any)
        setLocAclRuleId(r.rule_id)
        setLocAclDenyAction(r.deny_action as any)
        setLocAclGroupIds([])
      } else {
        setLocAclMode('rule')
        setLocAclRuleType('ip_access')
        setLocAclRuleId(0)
        setLocAclDenyAction('444')
        setLocAclGroupIds([])
      }
    } catch {
      setLocAclMode('rule')
      setLocAclRuleType('ip_access')
      setLocAclRuleId(0)
      setLocAclDenyAction('444')
      setLocAclGroupIds([])
    }
  }

  async function handleLocAclSave(loc: LocationRule) {
    setLocAclSaving(true)
    try {
      if (locAclMode === 'rule' && locAclRuleId !== 0) {
        await replaceLocationAcl(loc.id, 'rule', {
          ruleType: locAclRuleType, ruleId: locAclRuleId, denyAction: locAclDenyAction,
        })
      } else if (locAclMode === 'group') {
        await replaceLocationAcl(loc.id, 'group', { groupIds: locAclGroupIds })
      }
      setLocInlineAcl(null)
      const res = await getLocationRules(loc.domain)
      setLocationMap(m => ({ ...m, [loc.domain]: res.rules || [] }))
      fetchHosts()
    } catch (e: any) {
      toast.error(e.message || t('common.saveFailed'))
    } finally {
      setLocAclSaving(false)
    }
  }

  const fetchRouteStats = useCallback(async (domain: string) => {
    try {
      const data = await getRouteStats(domain)
      setStatsData(data)
    } catch {
      // 静默失败
    }
  }, [])

  const openStats = useCallback((domain: string) => {
    setStatsDomain(domain)
    setStatsData(null)
    fetchRouteStats(domain)
    if (statsTimerRef.current) clearInterval(statsTimerRef.current)
    statsTimerRef.current = setInterval(() => fetchRouteStats(domain), 3000)
  }, [fetchRouteStats])

  const closeStats = useCallback(() => {
    setStatsDomain(null)
    setStatsData(null)
    if (statsTimerRef.current) {
      clearInterval(statsTimerRef.current)
      statsTimerRef.current = null
    }
  }, [])

  useEffect(() => {
    return () => {
      if (statsTimerRef.current) clearInterval(statsTimerRef.current)
    }
  }, [])

  useEffect(() => {
    fetchHosts()
  }, [])



  function buildUpstream(addr: string, proto: string): string {
    const trimmed = addr.trim()
    if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) return trimmed
    return `${proto}://${trimmed}`
  }

  function parseUpstream(upstream: string): { proto: string, addr: string } {
    if (upstream.startsWith('https://')) return { proto: 'https', addr: upstream.slice(8) }
    if (upstream.startsWith('http://')) return { proto: 'http', addr: upstream.slice(7) }
    return { proto: 'http', addr: upstream }
  }

  async function handleAdd() {
    if (!domain.trim()) { toast.error(t('hosts.domainRequired')); return }
    if (!domain.includes('.')) { toast.error(t('hosts.domainFormatError')); return }
    if (addMode === 'single' && !upstream.trim()) { toast.error(t('hosts.upstreamRequired')); return }
    if (addMode === 'single' && upstream.includes(',')) { toast.error(t('hosts.singleUpstreamOnly')); return }
    if (addMode === 'multi' && !addMultiUpstream.trim()) { toast.error(t('hosts.upstreamRequired')); return }

    // 启用 HTTPS 且自动签发时，预检查 ACME 邮箱
    if (addSec.ssl_enabled && (sslMode === 'issue' || sslMode === 'dns-01')) {
      if (!(await checkAcmeEmail())) return
    }
    if (addSec.ssl_enabled && sslMode === 'dns-01' && !selectedDnsProviderId) {
      toast.error(t('certs.dnsProviderRequired'))
      return
    }
    // 启用 HTTPS 选择已有证书但未选择具体证书时，阻止保存
    if (addSec.ssl_enabled && sslMode === 'existing' && !selectedCertDomain) {
      toast.error(t('certSelector.selectCert'))
      return
    }

    const fullUpstream = addMode === 'multi'
      ? addMultiUpstream.split(',').map(s => buildUpstream(s.trim(), upstreamProto)).join(',')
      : buildUpstream(upstream, upstreamProto)
    setAddSubmitting(true)
    setAddMessage('')

    try {
      if (addSec.ssl_enabled && (sslMode === 'issue' || sslMode === 'dns-01')) {
        // 先创建路由（SSL 暂不启用），签发证书后再启用
        await addRoute({
          domain: domain.trim(),
          route_type: 'proxy',
          upstream: fullUpstream,
          forward_scheme: '',
          forward_domain: '',
          redirect_status_code: 301,
          preserve_path: true,
          custom_content: '',
          custom_headers: '',
          url_rewrite_pattern: '',
          url_rewrite_replacement: '',
          conditional_header_name: '',
          conditional_header_value: '',
          ssl_enabled: false,
          force_https: addSec.force_https,
          hsts: addSec.hsts, hsts_subdomains: addSec.hsts_subdomains, hsts_preload: addSec.hsts_preload,
          cache_assets: addCacheAssets,
          cache_ttl_seconds: addCacheTtl,
          cache_path_prefixes: addCachePathPrefixes
            .split(',')
            .map(s => s.trim())
            .filter(Boolean),
          min_http_version: addSec.min_http_version,
          cert_path: null, key_path: null,
          custom_content_type: 'inline',
          ssl_verify: addSec.ssl_verify,
          enable_x_content_type_options: addSec.enable_x_content_type_options,
          enable_x_frame_options: addSec.enable_x_frame_options,
          enable_referrer_policy: addSec.enable_referrer_policy,
          lb_policy: addLbPolicy,
          lb_weights: addLbWeights,
          circuit_breaker_enabled: addCbEnabled,
          cb_window_secs: addCbWindow,
          cb_failure_percent: addCbFailurePercent,
          cb_min_requests: addCbMinRequests,
          cb_recovery_secs: addCbRecoverySecs,
          slow_start_secs: addSlowStartSecs,
          upstream_timeout_secs: addUpstreamTimeout,
          multi_backend: addMode === 'multi',
          grpc_enabled: addGrpcEnabled,
          ssl_cert_id: null,
          enabled: true,
        })

        const ok = await issueAndWait(
          domain.trim(), sslMode, selectedDnsProviderId,
          { issuing: t('hosts.issuingCert'), success: t('hosts.certIssueSuccess') },
          setAddMessage,
        )
        if (!ok) {
          toast.error(t('hosts.certIssueFailed'))
          fetchHosts()
          setAddSubmitting(false)
          return
        }
      } else if (addSec.ssl_enabled && sslMode === 'existing' && selectedCertDomain) {
        const cert = certs.find(c => c.domain === selectedCertDomain)
        if (!cert || !cert.key_path) {
          toast.error(t('hosts.certNoKey'))
          setAddSubmitting(false)
          return
        }
        await addRoute({
          domain: domain.trim(), route_type: 'proxy', upstream: fullUpstream,
          forward_scheme: '', forward_domain: '', redirect_status_code: 301, preserve_path: true,
          custom_content: '', custom_headers: '',
          url_rewrite_pattern: '', url_rewrite_replacement: '',
          conditional_header_name: '', conditional_header_value: '',
          ssl_enabled: true,
          force_https: addSec.force_https,
          hsts: addSec.hsts, hsts_subdomains: addSec.hsts_subdomains, hsts_preload: addSec.hsts_preload,
          cache_assets: addCacheAssets,
          cache_ttl_seconds: addCacheTtl,
          cache_path_prefixes: addCachePathPrefixes
            .split(',')
            .map(s => s.trim())
            .filter(Boolean),
          min_http_version: addSec.min_http_version,
          cert_path: cert.cert_path,
          key_path: cert.key_path,
          custom_content_type: 'inline',
          ssl_verify: addSec.ssl_verify,
          enable_x_content_type_options: addSec.enable_x_content_type_options,
          enable_x_frame_options: addSec.enable_x_frame_options,
          enable_referrer_policy: addSec.enable_referrer_policy,
          lb_policy: addLbPolicy,
          lb_weights: addLbWeights,
          circuit_breaker_enabled: addCbEnabled,
          cb_window_secs: addCbWindow,
          cb_failure_percent: addCbFailurePercent,
          cb_min_requests: addCbMinRequests,
          cb_recovery_secs: addCbRecoverySecs,
          slow_start_secs: addSlowStartSecs,
          upstream_timeout_secs: addUpstreamTimeout,
          multi_backend: addMode === 'multi',
          grpc_enabled: addGrpcEnabled,
          ssl_cert_id: cert.id,
          enabled: true,
          canary_enabled: false,
          canary_target_index: 0,
          canary_start_percent: 5,
          canary_end_percent: 100,
          canary_duration_secs: 600,
          canary_status: 'idle',
          source: 'manual',
          docker_container_id: null,
        })
      } else {
        await addRoute({
          domain: domain.trim(), route_type: 'proxy', upstream: fullUpstream,
          forward_scheme: '', forward_domain: '', redirect_status_code: 301, preserve_path: true,
          custom_content: '', custom_headers: '',
          url_rewrite_pattern: '', url_rewrite_replacement: '',
          conditional_header_name: '', conditional_header_value: '',
          ssl_enabled: false,
          force_https: addSec.force_https,
          hsts: addSec.hsts, hsts_subdomains: addSec.hsts_subdomains, hsts_preload: addSec.hsts_preload,
          cache_assets: addCacheAssets,
          cache_ttl_seconds: addCacheTtl,
          cache_path_prefixes: addCachePathPrefixes
            .split(',')
            .map(s => s.trim())
            .filter(Boolean),
          min_http_version: addSec.min_http_version,
          cert_path: null, key_path: null,
          custom_content_type: 'inline',
          ssl_verify: addSec.ssl_verify,
          enable_x_content_type_options: addSec.enable_x_content_type_options,
          enable_x_frame_options: addSec.enable_x_frame_options,
          enable_referrer_policy: addSec.enable_referrer_policy,
          lb_policy: addLbPolicy,
          lb_weights: addLbWeights,
          circuit_breaker_enabled: addCbEnabled,
          cb_window_secs: addCbWindow,
          cb_failure_percent: addCbFailurePercent,
          cb_min_requests: addCbMinRequests,
          cb_recovery_secs: addCbRecoverySecs,
          slow_start_secs: addSlowStartSecs,
          upstream_timeout_secs: addUpstreamTimeout,
          multi_backend: addMode === 'multi',
          grpc_enabled: addGrpcEnabled,
          ssl_cert_id: null,
          enabled: true,
          canary_enabled: false,
          canary_target_index: 0,
          canary_start_percent: 5,
          canary_end_percent: 100,
          canary_duration_secs: 600,
          canary_status: 'idle',
          source: 'manual',
          docker_container_id: null,
        })
      }
      setAddSubmitting(false)
      setDomain(''); setUpstream(''); setUpstreamProto('http')
      setAddMultiUpstream('')
      setAddLbPolicy('random'); setAddLbWeights('')
      setAddCbEnabled(true); setAddCbWindow(30); setAddCbFailurePercent(50); setAddCbMinRequests(5); setAddCbRecoverySecs(30); setAddSlowStartSecs(30)
      setAddUpstreamTimeout(0)
      setAddSec(defaultSecurityOptions())
      setAddCacheTtl(86400); setAddCachePathPrefixes(''); setAddCacheAssets(false); setAddGrpcEnabled(false)
      setSslMode('issue'); setSelectedCertDomain(''); setSelectedDnsProviderId(0)
      setAddMessage('')
      try { await saveAclBinding(domain.trim(), addAcl) } catch (e: any) { console.error('ACL 保存失败:', e) }
      setAddAcl(defaultAclBinding())
      setAddMode(null)
      fetchHosts()
      refreshCerts()
    } catch (err: any) {
      setAddSubmitting(false)
      setAddMessage(err.message)
    }
  }

  function openEdit(h: RouteEntry) {
    const { proto, addr } = parseUpstream(h.upstream)
    setEditTarget({ ...h })
    setEditUpstream(addr)
    setEditUpstreamProto(proto)
    setEditLbPolicy(h.lb_policy || 'random')
    setEditLbWeights(h.lb_weights || '')
    setEditCbEnabled(h.circuit_breaker_enabled ?? true)
    setEditCbWindow(h.cb_window_secs || 30)
    setEditCbFailurePercent(h.cb_failure_percent || 50)
    setEditCbMinRequests(h.cb_min_requests || 5)
    setEditCbRecoverySecs(h.cb_recovery_secs || 30)
    setEditSlowStartSecs(h.slow_start_secs || 30)
    setEditUpstreamTimeout(h.upstream_timeout_secs || 0)
    setEditMultiBackend(h.multi_backend ?? false)
    setEditGrpcEnabled(h.grpc_enabled ?? false)
    if (h.multi_backend) {
      // 多后端：解析出地址部分（去掉协议前缀）
      const addrs = h.upstream.split(',').map(s => {
        const u = s.trim()
        if (u.startsWith('https://')) return u.slice(8)
        if (u.startsWith('http://')) return u.slice(7)
        return u
      })
      setEditMultiUpstream(addrs.join(', '))
    } else {
      setEditMultiUpstream('')
    }
    setEditCacheTtl(h.cache_ttl_seconds || 86400)
    setEditCachePathPrefixes(Array.isArray(h.cache_path_prefixes) ? h.cache_path_prefixes.join(', ') : '')
    setEditSslMode(h.ssl_enabled ? (h.cert_path ? 'existing' : 'none') : 'existing')
    setEditSelectedCertDomain('')
    setEditSelectedDnsProviderId(0)
    setEditAcl(defaultAclBinding())
  }

  async function handleEdit() {
    if (!editTarget) return
    if (!editMultiBackend && !editUpstream.trim()) { toast.error(t('hosts.upstreamRequired')); return }
    if (editMultiBackend && !editMultiUpstream.trim()) { toast.error(t('hosts.upstreamRequired')); return }

    const fullUpstream = editMultiBackend
      ? editMultiUpstream.split(',').map(s => buildUpstream(s.trim(), editUpstreamProto)).join(',')
      : buildUpstream(editUpstream, editUpstreamProto)

    // 启用 HTTPS 但未选择证书方式时，阻止保存
    if (editTarget.ssl_enabled && editSslMode === 'none') {
      toast.error(t('certSelector.selectCertMethod'))
      return
    }
    // 启用 HTTPS 选择已有证书但未选择具体证书时，阻止保存
    if (editTarget.ssl_enabled && editSslMode === 'existing' && !editTarget.cert_path && !editSelectedCertDomain) {
      toast.error(t('certSelector.selectCert'))
      return
    }

    // 启用 HTTPS 且自动签发时，预检查 ACME 邮箱
    if (editTarget.ssl_enabled && (editSslMode === 'issue' || editSslMode === 'dns-01')) {
      if (!(await checkAcmeEmail())) return
    }
    if (editTarget.ssl_enabled && editSslMode === 'dns-01' && !editSelectedDnsProviderId) {
      toast.error(t('certs.dnsProviderRequired'))
      return
    }

    setEditSubmitting(true)
    setEditMessage('')

    try {
      const req: UpdateRouteReq = {
        upstream: fullUpstream,
        ssl_enabled: editTarget.ssl_enabled,
        force_https: editTarget.force_https,
        hsts: editTarget.hsts,
        hsts_subdomains: editTarget.hsts_subdomains,
        hsts_preload: editTarget.hsts_preload,
        cache_assets: editTarget.cache_assets,
        cache_ttl_seconds: editCacheTtl,
        cache_path_prefixes: editCachePathPrefixes
          .split(',')
          .map(s => s.trim())
          .filter(Boolean),
        min_http_version: editTarget.min_http_version,
        ssl_verify: editTarget.ssl_verify,
        enable_x_content_type_options: editTarget.enable_x_content_type_options,
        enable_x_frame_options: editTarget.enable_x_frame_options,
        enable_referrer_policy: editTarget.enable_referrer_policy,
        lb_policy: editLbPolicy,
        lb_weights: editLbWeights,
        circuit_breaker_enabled: editCbEnabled,
        cb_window_secs: editCbWindow,
        cb_failure_percent: editCbFailurePercent,
        cb_min_requests: editCbMinRequests,
        cb_recovery_secs: editCbRecoverySecs,
        slow_start_secs: editSlowStartSecs,
        upstream_timeout_secs: editUpstreamTimeout,
        multi_backend: editMultiBackend,
        grpc_enabled: editGrpcEnabled,
      }

      if (editTarget.ssl_enabled && editSslMode === 'issue' && !editTarget.cert_path) {
        setEditMessage(t('hosts.issuingCert'))
        await issueCert(editTarget.domain)
        const result = await waitForCert(editTarget.domain)
        if (result === 'success') {
          req.ssl_enabled = true
        } else {
          toast.error(t('hosts.certIssueFailed'))
          setEditSubmitting(false)
          setEditMessage('')
          return
        }
      } else if (editTarget.ssl_enabled && editSslMode === 'dns-01' && !editTarget.cert_path) {
        setEditMessage(t('hosts.issuingCert'))
        await issueCertDns(editTarget.domain, editSelectedDnsProviderId)
        const result = await waitForCert(editTarget.domain)
        if (result === 'success') {
          req.ssl_enabled = true
        } else {
          toast.error(t('hosts.certIssueFailed'))
          setEditSubmitting(false)
          setEditMessage('')
          return
        }
      } else if (editTarget.ssl_enabled && editSslMode === 'existing' && editSelectedCertDomain) {
        const cert = certs.find(c => c.domain === editSelectedCertDomain)
        if (!cert || !cert.key_path) {
          toast.error(t('hosts.certNoKey'))
          setEditSubmitting(false)
          return
        }
        req.cert_path = cert.cert_path
        req.key_path = cert.key_path
        req.ssl_cert_id = cert.id
      }

      if (!editTarget.ssl_enabled) {
        // 取消 HTTPS 时不清除 cert_path/key_path/ssl_cert_id
        // 保留证书引用，方便重新启用时恢复
      }

      await updateRoute(editTarget.domain, req)
      try { await saveAclBinding(editTarget.domain, editAcl) } catch (e: any) { console.error('ACL 保存失败:', e) }
      setEditSubmitting(false)
      setEditTarget(null)
      setEditMessage('')
      setEditAcl(defaultAclBinding())
      fetchHosts()
      refreshCerts()
    } catch (err: any) {
      setEditSubmitting(false)
      setEditMessage(err.message)
    }
  }

  async function handleDelete(d: string) {
    try {
      await deleteRoute(d)
      setDeleteTarget(null)
      fetchHosts()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  async function handleExportRoute(h: RouteEntry) {
    try {
      const data = await exportDeclarative()
      const route = data.routes.find(r => r.domain === h.domain)
      if (route) {
        navigator.clipboard.writeText(JSON.stringify({ routes: [route] }, null, 2)).then(
          () => toast.success(t('common.exportCopied')),
          () => toast.error('Copy failed')
        )
      } else {
        toast.error('Route not found in export')
      }
    } catch (err: any) {
      toast.error(err.message || 'Export failed')
    }
  }

  async function handleToggle(h: RouteEntry) {
    try {
      await updateRoute(h.domain, { enabled: !h.enabled })
      fetchHosts()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  function openCanary(h: RouteEntry) {
    setCanaryDomain(h.domain)
    setCanaryMessage('')
    setCanaryTargetIdx(0)
    setCanaryStartPct(h.canary_start_percent || 5)
    setCanaryEndPct(h.canary_end_percent || 100)
    setCanaryDuration(h.canary_duration_secs || 600)
    if (h.canary_status === 'running') {
      canaryStatus(h.domain).then(res => {
        setCanaryDetail(res)
      }).catch(() => setCanaryDetail(null))
    } else {
      setCanaryDetail(null)
    }
  }

  async function handleCanaryStart() {
    if (!canaryDomain) return
    setCanarySubmitting(true)
    setCanaryMessage('')
    try {
      await canaryStart(canaryDomain, {
        target_index: canaryTargetIdx,
        start_percent: canaryStartPct,
        end_percent: canaryEndPct,
        duration_secs: canaryDuration,
        error_threshold_percent: canaryErrorThreshold,
        min_requests: canaryMinRequests,
      })
      setCanaryMessage(t('canary.started'))
      fetchHosts()
      // 刷新状态
      const res = await canaryStatus(canaryDomain)
      setCanaryDetail(res)
    } catch (err: any) {
      setCanaryMessage(err.message)
    } finally {
      setCanarySubmitting(false)
    }
  }

  async function handleCanaryStop() {
    if (!canaryDomain) return
    setCanarySubmitting(true)
    setCanaryMessage('')
    try {
      await canaryStop(canaryDomain)
      setCanaryMessage(t('canary.stopped'))
      fetchHosts()
      setCanaryDomain(null)
    } catch (err: any) {
      setCanaryMessage(err.message)
    } finally {
      setCanarySubmitting(false)
    }
  }

  async function handleCanaryRollback(domain: string) {
    if (!confirm(t('canary.rollbackConfirm'))) return
    try {
      await canaryRollback(domain)
      fetchHosts()
      setCanaryDomain(null)
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-sm font-medium leading-tight whitespace-pre-line">
          <span className="sm:hidden">{t('hosts.titleNarrow')}</span>
          <span className="hidden sm:inline">{t('hosts.title')}</span>
        </h1>
        <div className="flex gap-2">
          <button onClick={() => setAddMode('single')}
            className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90">
            {t('hosts.addProxy')}
          </button>
          <button onClick={() => setAddMode('multi')}
            className="px-3 py-1.5 text-sm rounded-md bg-secondary text-secondary-foreground hover:bg-secondary/90">
            {t('hosts.addLB')}
          </button>
          <button onClick={() => setDeclareOpen(true)}
            className="px-3 py-1.5 text-sm rounded-md bg-secondary text-secondary-foreground hover:bg-secondary/90">
            {t('common.declarativeImport')}
          </button>
        </div>
      </div>

      {loadError && (
        <div className="border border-destructive/50 rounded-lg p-4 text-sm text-destructive">
          {loadError}
        </div>
      )}

      <div className="overflow-x-auto min-w-0">
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b text-muted-foreground text-left">
            <th className="pb-2 px-2 pl-6 font-medium">{t('hosts.domain')}</th>
            <th className="pb-2 px-2 font-medium">{t('hosts.upstream')}</th>
            <th className="pb-2 px-2 font-medium">{t('hosts.protocol')}</th>
            <th className="pb-2 px-2 font-medium">{t('hosts.status')}</th>
            <th className="pb-2 px-2"></th>
          </tr>
        </thead>
        <tbody>
          {hosts.map(h => {
            const hasLocations = (h.locations && h.locations.length > 0) || (locationMap[h.domain] && locationMap[h.domain].length > 0)
            const locations = locationMap[h.domain] || h.locations || []
            const isExpanded = expandedDomains.has(h.domain)
            return (
              <Fragment key={h.domain}>
              <tr className="border-b last:border-0">
              <td className="py-3 px-2 font-medium">
                <div className="flex items-center gap-2">
                  <StatusDot active={h.enabled} />
                  <a href={`https://${h.domain}`} target="_blank" rel="noopener noreferrer"
                    className="hover:underline text-primary">{h.domain}</a>
                  {hasLocations && (
                    <button
                      onClick={() => toggleLocations(h.domain)}
                      className="inline-flex items-center justify-center w-3.5 h-3.5 text-muted-foreground/60 hover:text-primary transition-all"
                      title={isExpanded ? t('hosts.collapseLocations') : t('hosts.expandLocations')}
                    >
                      <svg className={`w-2.5 h-2.5 transition-transform ${isExpanded ? 'rotate-90' : ''}`} viewBox="0 0 8 12" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
                        <polyline points="1,1 6,6 1,11" />
                      </svg>
                    </button>
                  )}
                  {h.source === 'docker' && (
                    <span className="text-xs px-1.5 py-0.5 rounded-full bg-blue-100 text-blue-700">Docker</span>
                  )}
                  {h.source === 'declarative' && (
                    <span className="text-xs px-1.5 py-0.5 rounded-full bg-purple-100 text-purple-700">{t('hosts.declarative')}</span>
                  )}
                </div>
              </td>
              <td className="py-3 px-2 text-muted-foreground font-mono text-xs whitespace-nowrap">
                {h.upstream}
                {h.lb_policy && h.lb_policy !== 'random' && (
                  <span className="ml-1 text-xs px-1.5 py-0.5 rounded-full bg-amber-100 text-amber-700">
                    {h.lb_policy === 'round_robin' ? 'RR' : 'Hash'}
                  </span>
                )}
              </td>
              <td className="py-3 px-2">
                <span className={`text-xs px-2 py-0.5 rounded-full whitespace-nowrap ${h.ssl_enabled ? 'bg-green-100 text-green-700' : 'bg-gray-100 text-gray-600'}`}>
                  {h.ssl_enabled ? 'HTTPS' : 'HTTP'}
                </span>
                {h.min_http_version && h.min_http_version !== '1.0' && (
                  <span className="text-xs px-2 py-0.5 rounded-full bg-purple-100 text-purple-700 ml-1 whitespace-nowrap">
                    ≥ HTTP/{h.min_http_version}
                  </span>
                )}
                {h.grpc_enabled && (
                  <span className="text-xs px-2 py-0.5 rounded-full bg-cyan-100 text-cyan-700 ml-1 whitespace-nowrap">
                    gRPC
                  </span>
                )}
              </td>
              <td className="py-3 px-2">
                <div className="flex gap-1">
                  <span className={`text-xs px-1.5 py-0.5 rounded-full whitespace-nowrap ${h.enabled ? 'bg-blue-100 text-blue-700' : 'bg-gray-100 text-gray-500'}`}>
                    {h.enabled ? t('hosts.running') : t('hosts.stopped')}
                  </span>
                  {h.canary_status === 'running' && (
                    <span className="text-xs px-1.5 py-0.5 rounded-full bg-orange-100 text-orange-700 whitespace-nowrap">
                      Canary
                    </span>
                  )}
                  {h.canary_status === 'completed' && (
                    <span className="text-xs px-1.5 py-0.5 rounded-full bg-green-100 text-green-700 whitespace-nowrap">
                      Completed
                    </span>
                  )}
                  {h.canary_status === 'rolled_back' && (
                    <span className="text-xs px-1.5 py-0.5 rounded-full bg-red-100 text-red-700 whitespace-nowrap">
                      Rolled Back
                    </span>
                  )}
                </div>
              </td>
              <td className="py-3 px-2 text-right space-x-3 whitespace-nowrap">
                <button onClick={() => openStats(h.domain)} className="text-xs text-muted-foreground hover:text-primary" title={t('hosts.routeStats')}>
                  <svg xmlns="http://www.w3.org/2000/svg" className="inline w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>
                </button>
                {h.multi_backend && h.canary_status !== 'running' && h.canary_status !== 'completed' && h.lb_policy !== 'ip_hash' && (
                  <button onClick={() => openCanary(h)} className="text-xs text-orange-600 hover:underline">
                    Canary
                  </button>
                )}
                {h.canary_status === 'running' && (
                  <>
                    <button onClick={() => openCanary(h)} className="text-xs text-orange-600 hover:underline">
                      {t('canary.detail')}
                    </button>
                    <button onClick={() => handleCanaryRollback(h.domain)} className="text-xs text-destructive hover:underline">
                      {t('canary.rollback')}
                    </button>
                  </>
                )}
                {h.canary_status === 'completed' && (
                  <button onClick={() => handleCanaryRollback(h.domain)} className="text-xs text-destructive hover:underline">
                    {t('canary.rollback')}
                  </button>
                )}
                <button onClick={() => handleToggle(h)} className="text-xs text-muted-foreground hover:underline">
                  {h.enabled ? t('hosts.disable') : t('hosts.enable')}
                </button>
                <button onClick={() => openEdit(h)} className="text-xs text-muted-foreground hover:underline">{t('common.edit')}</button>
                <button onClick={() => handleExportRoute(h)} className="text-xs text-muted-foreground hover:underline">{t('common.exportRoute')}</button>
                <button onClick={() => setDeleteTarget(h.domain)} className="text-xs text-destructive hover:underline">{t('common.delete')}</button>
              </td>
            </tr>
            {/* 展开的子路由行：单行小字号 + 行内编辑/ACL展开 */}
            {isExpanded && locations.map(loc => (
              <Fragment key={`loc-${loc.id}`}>
              <tr className="border-b last:border-0">
                <td colSpan={5} className="py-1.5 px-2">
                  <div className="flex items-center gap-1.5 text-[11px]">
                    {/* L型制表符 */}
                    <span className="ml-6 text-border font-mono leading-none select-none">└─</span>
                    <span className={`pl-1 pr-1.5 py-0.5 flex items-center gap-1.5 flex-1 min-w-0 rounded ${!loc.enabled ? 'bg-gray-100/60 dark:bg-gray-800/40' : ''}`}>
                      <span className={`font-mono px-1 py-0.5 rounded ${!loc.enabled ? 'bg-gray-300 dark:bg-gray-600 text-gray-500' : 'bg-muted'}`}>{loc.path_pattern}</span>
                      <span className="text-muted-foreground font-mono">{loc.match_type === 'exact' ? '=' : '~'}</span>
                      <span className={`px-1 py-0.5 rounded font-medium ${!loc.enabled ? 'bg-gray-300 text-gray-500 dark:bg-gray-600 dark:text-gray-400' : 'bg-blue-100 text-blue-700 dark:bg-blue-900 dark:text-blue-300'}`}>
                        {loc.action === 'redirect' ? t('locationRules.actionRedirect') : loc.action === 'proxy' ? t('locationRules.actionProxy') : loc.action === 'rewrite' ? t('locationRules.actionRewrite') : loc.action === 'inherit' ? t('locationRules.actionInherit') : loc.action}
                      </span>
                      {loc.action === 'redirect' && loc.redirect_url && (
                        <span className="text-muted-foreground font-mono truncate">{loc.redirect_status || 301}→{loc.redirect_url}</span>
                      )}
                      {loc.action === 'proxy' && loc.upstream && (
                        <span className="text-muted-foreground font-mono truncate">⇢{loc.upstream}</span>
                      )}
                      {loc.action === 'rewrite' && loc.rewrite_pattern && (
                        <span className="text-muted-foreground font-mono truncate">{loc.rewrite_pattern}→{loc.rewrite_replacement || ''}</span>
                      )}
                      {loc.action === 'inherit' && (
                        <span className="text-muted-foreground font-mono truncate">{t('locationRules.inheritHint')}</span>
                      )}
                      {loc.cache_enabled === true && (
                        <span className="px-1 py-0.5 rounded text-[9px] bg-green-100 text-green-700 dark:bg-green-900 dark:text-green-300">Cache: {loc.cache_ttl_seconds ? `${loc.cache_ttl_seconds}s` : 'ON'}</span>
                      )}
                      {loc.cache_enabled === false && (
                        <span className="px-1 py-0.5 rounded text-[9px] bg-red-100 text-red-700 dark:bg-red-900 dark:text-red-300">Cache: OFF</span>
                      )}
                    </span>
                    {/* ACL 状态胶囊 - 靠右对齐 */}
                    <span className="shrink-0 ml-auto">
                      {loc.acl_overrides && loc.acl_overrides.length > 0 || loc.group_overrides && loc.group_overrides.length > 0 ? (
                        <span className={`px-1.5 py-0.5 rounded-full whitespace-nowrap ${!loc.enabled ? 'bg-gray-200 text-gray-400 dark:bg-gray-700 dark:text-gray-500' : 'bg-amber-100 text-amber-700 dark:bg-amber-900 dark:text-amber-300'}`}>{t('hosts.aclCustom')}</span>
                      ) : (
                        <span className={`px-1.5 py-0.5 rounded-full whitespace-nowrap ${!loc.enabled ? 'bg-gray-200 text-gray-400 dark:bg-gray-700 dark:text-gray-500' : 'bg-gray-100 text-gray-500 dark:bg-gray-800 dark:text-gray-400'}`}>{t('hosts.aclInherit')}</span>
                      )}
                    </span>
                    {/* 操作按钮 */}
                    <span className="flex items-center gap-2 shrink-0 pr-1">
                      <button onClick={() => handleLocationToggle(loc)} className="text-muted-foreground hover:text-primary">
                        {loc.enabled ? t('hosts.disable') : t('hosts.enable')}
                      </button>
                      <button onClick={() => locInlineEdit === loc.id ? setLocInlineEdit(null) : openLocInlineEdit(loc)}
                        className={locInlineEdit === loc.id ? 'text-primary font-medium' : 'text-muted-foreground hover:text-primary'}>
                        {t('common.edit')}
                      </button>
                      <button onClick={() => locInlineAcl === loc.id ? setLocInlineAcl(null) : openLocInlineAcl(loc)}
                        className={locInlineAcl === loc.id ? 'text-amber-600 font-medium' : 'text-amber-600 hover:text-amber-700'}>
                        {t('hosts.aclEditBtn')}
                      </button>
                      <button onClick={() => handleLocationDelete(loc)} className="text-destructive hover:underline">{t('common.delete')}</button>
                    </span>
                  </div>
                </td>
              </tr>
              {/* 行内编辑展开 */}
              {locInlineEdit === loc.id && (
                <tr className="border-b">
                  <td colSpan={5} className="py-2.5 px-2">
                    <div className="ml-16 pl-4 border-l border-primary/20 space-y-2 text-[11px]">
                      <div className="grid grid-cols-2 gap-2">
                        <div>
                          <label className="text-muted-foreground">{t('locationRules.pathPattern')}</label>
                          <input value={locEditForm.path_pattern} onChange={e => setLocEditForm({ ...locEditForm, path_pattern: e.target.value })}
                            className="mt-0.5 w-full px-2 py-1 border rounded bg-background outline-none focus:ring-1 focus:ring-ring" />
                        </div>
                        <div>
                          <label className="text-muted-foreground">{t('locationRules.matchType')}</label>
                          <select value={locEditForm.match_type} onChange={e => setLocEditForm({ ...locEditForm, match_type: e.target.value as any })}
                            className="mt-0.5 w-full px-2 py-1 border rounded bg-background outline-none">
                            <option value="prefix">{t('locationRules.matchPrefix')}</option>
                            <option value="exact">{t('locationRules.matchExact')}</option>
                          </select>
                        </div>
                      </div>
                      <div className="grid grid-cols-2 gap-2">
                        <div>
                          <label className="text-muted-foreground">{t('locationRules.action')}</label>
                          <select value={locEditForm.action} onChange={e => setLocEditForm({ ...locEditForm, action: e.target.value as any })}
                            className="mt-0.5 w-full px-2 py-1 border rounded bg-background outline-none">
                            <option value="redirect">{t('locationRules.actionRedirect')}</option>
                            <option value="proxy">{t('locationRules.actionProxy')}</option>
                            <option value="rewrite">{t('locationRules.actionRewrite')}</option>
                          </select>
                        </div>
                        <div>
                          <label className="text-muted-foreground">{t('locationRules.priority')}</label>
                          <input type="number" value={locEditForm.priority} onChange={e => setLocEditForm({ ...locEditForm, priority: parseInt(e.target.value) || 0 })}
                            className="mt-0.5 w-full px-2 py-1 border rounded bg-background outline-none" />
                        </div>
                      </div>
                      {locEditForm.action === 'redirect' && (
                        <div className="grid grid-cols-2 gap-2">
                          <div>
                            <label className="text-muted-foreground">{t('locationRules.redirectUrl')}</label>
                            <input value={locEditForm.redirect_url} onChange={e => setLocEditForm({ ...locEditForm, redirect_url: e.target.value })}
                              className="mt-0.5 w-full px-2 py-1 border rounded bg-background outline-none focus:ring-1 focus:ring-ring" />
                          </div>
                          <div>
                            <label className="text-muted-foreground">{t('locationRules.redirectStatus')}</label>
                            <select value={locEditForm.redirect_status} onChange={e => setLocEditForm({ ...locEditForm, redirect_status: parseInt(e.target.value) })}
                              className="mt-0.5 w-full px-2 py-1 border rounded bg-background outline-none">
                              <option value={301}>301</option><option value={302}>302</option><option value={307}>307</option><option value={308}>308</option>
                            </select>
                          </div>
                        </div>
                      )}
                      {locEditForm.action === 'proxy' && (
                        <div>
                          <label className="text-muted-foreground">{t('locationRules.proxyUpstream')}</label>
                          <input value={locEditForm.upstream} onChange={e => setLocEditForm({ ...locEditForm, upstream: e.target.value })}
                            className="mt-0.5 w-full px-2 py-1 border rounded bg-background outline-none focus:ring-1 focus:ring-ring" />
                        </div>
                      )}
                      {locEditForm.action === 'rewrite' && (
                        <div className="grid grid-cols-2 gap-2">
                          <div>
                            <label className="text-muted-foreground">{t('locationRules.rewritePattern')}</label>
                            <input value={locEditForm.rewrite_pattern} onChange={e => setLocEditForm({ ...locEditForm, rewrite_pattern: e.target.value })}
                              className="mt-0.5 w-full px-2 py-1 border rounded bg-background outline-none focus:ring-1 focus:ring-ring font-mono" />
                          </div>
                          <div>
                            <label className="text-muted-foreground">{t('locationRules.rewriteReplacement')}</label>
                            <input value={locEditForm.rewrite_replacement} onChange={e => setLocEditForm({ ...locEditForm, rewrite_replacement: e.target.value })}
                              className="mt-0.5 w-full px-2 py-1 border rounded bg-background outline-none focus:ring-1 focus:ring-ring font-mono" />
                          </div>
                        </div>
                      )}
                      <div className="flex items-center gap-3">
                        <label className="flex items-center gap-1.5">
                          <input type="checkbox" checked={locEditForm.enabled} onChange={e => setLocEditForm({ ...locEditForm, enabled: e.target.checked })} />
                          {t('common.enabled')}
                        </label>
                        <button onClick={() => handleLocEditSave(loc)} disabled={locEditSaving}
                          className="px-3 py-1 rounded bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50">
                          {locEditSaving ? t('common.processing') : t('common.save')}
                        </button>
                        <button onClick={() => setLocInlineEdit(null)}
                          className="px-3 py-1 rounded border hover:bg-accent">{t('common.cancel')}</button>
                      </div>
                    </div>
                  </td>
                </tr>
              )}
              {/* 行内 ACL 单行展开 */}
              {locInlineAcl === loc.id && (
                <tr className="border-b">
                  <td colSpan={5} className="py-2 px-2">
                    <div className="ml-16 pl-4 border-l border-amber-300 text-[11px] flex items-center gap-2 flex-wrap">
                      {/* 模式切换：单规则 / 规则组 */}
                      <select value={locAclMode} onChange={e => setLocAclMode(e.target.value as any)}
                        className="px-1.5 py-0.5 border rounded bg-background outline-none">
                        <option value="rule">{t('acl.singleRule')}</option>
                        <option value="group">{t('acl.ruleGroup')}</option>
                      </select>
                      {locAclMode === 'rule' ? (<>
                        <select value={locAclRuleType} onChange={e => { setLocAclRuleType(e.target.value as any); setLocAclRuleId(0) }}
                          className="px-1.5 py-0.5 border rounded bg-background outline-none">
                          <option value="ip_access">{t('acl.ipAccess')}</option>
                          <option value="basic_auth">{t('acl.basicAuth')}</option>
                          <option value="rate_limit">{t('acl.rateLimit')}</option>
                        </select>
                        <select value={locAclRuleId} onChange={e => setLocAclRuleId(Number(e.target.value))}
                          className="px-1.5 py-0.5 border rounded bg-background outline-none min-w-[120px]">
                          <option value={0}>{t('acl.selectRulePlaceholder')}</option>
                          {locAclRuleType === 'ip_access' && locAclRules.ip.map(r => (
                            <option key={r.id} value={r.id}>{r.name}</option>
                          ))}
                          {locAclRuleType === 'basic_auth' && locAclRules.auth.map(r => (
                            <option key={r.id} value={r.id}>{r.name}</option>
                          ))}
                          {locAclRuleType === 'rate_limit' && locAclRules.rate.map(r => (
                            <option key={r.id} value={r.id}>{r.name}</option>
                          ))}
                        </select>
                        <span className="text-muted-foreground">{t('acl.denyAction')}</span>
                        <select value={locAclDenyAction} onChange={e => setLocAclDenyAction(e.target.value as any)}
                          className="px-1.5 py-0.5 border rounded bg-background outline-none">
                          <option value="444">444 {t('acl.deny444')}</option>
                          <option value="403">403 Forbidden</option>
                        </select>
                      </>) : (<>
                        {locAclGroups.length > 0 ? (
                          <div className="flex flex-wrap gap-1.5">
                            {locAclGroups.map(g => (
                              <label key={g.id} className="flex items-center gap-1 cursor-pointer">
                                <input type="checkbox" checked={locAclGroupIds.includes(g.id)}
                                  onChange={e => {
                                    if (e.target.checked) setLocAclGroupIds([...locAclGroupIds, g.id])
                                    else setLocAclGroupIds(locAclGroupIds.filter(id => id !== g.id))
                                  }}
                                  className="w-3 h-3" />
                                <span className="text-[11px]">{g.name}</span>
                              </label>
                            ))}
                          </div>
                        ) : (
                          <span className="text-muted-foreground">{t('acl.noGroups')}</span>
                        )}
                      </>)}
                      <button onClick={() => handleLocAclSave(loc)} disabled={locAclSaving || (locAclMode === 'rule' && locAclRuleId === 0) || (locAclMode === 'group' && locAclGroupIds.length === 0)}
                        className="px-2.5 py-0.5 rounded bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50">
                        {locAclSaving ? t('common.processing') : t('common.save')}
                      </button>
                      <button onClick={() => { setLocInlineAcl(null); setLocAclRuleId(0); setLocAclGroupIds([]) }}
                        className="px-2.5 py-0.5 rounded border hover:bg-accent">{t('common.cancel')}</button>
                      <button onClick={async () => {
                        setLocAclSaving(true)
                        try {
                          await replaceLocationAcl(loc.id, 'inherit')
                          setLocInlineAcl(null)
                          setLocAclRuleId(0)
                          setLocAclGroupIds([])
                          const res = await getLocationRules(loc.domain)
                          setLocationMap(m => ({ ...m, [loc.domain]: res.rules || [] }))
                          fetchHosts()
                        } catch (e: any) { toast.error(e.message || t('common.saveFailed')) }
                        finally { setLocAclSaving(false) }
                      }} disabled={locAclSaving}
                        className="px-2.5 py-0.5 rounded border text-muted-foreground hover:text-destructive hover:border-destructive disabled:opacity-50">
                        {t('hosts.aclInherit')}
                      </button>
                    </div>
                  </td>
                </tr>
              )}
              </Fragment>
            ))}
            </Fragment>
            )
          })}
          {hosts.length === 0 && (
            <tr><td colSpan={5} className="py-8 text-center text-muted-foreground">{t('hosts.noRules')}</td></tr>
          )}
        </tbody>
      </table>
      </div>

      {addMode && (
        <TabbedFormDialog
          title={addMode === 'single' ? t('hosts.addProxyTitle') : t('hosts.addLBTitle')}
          submitting={addSubmitting}
          message={addMessage}
          onSubmit={handleAdd}
          onCancel={() => {
            setAddMode(null)
            setDomain(''); setUpstream(''); setUpstreamProto('http')
            setAddMultiUpstream('')
            setAddLbPolicy('random'); setAddLbWeights('')
            setAddCbEnabled(true); setAddCbWindow(30); setAddCbFailurePercent(50); setAddCbMinRequests(5); setAddCbRecoverySecs(30); setAddSlowStartSecs(30)
            setAddUpstreamTimeout(0)
            setAddSec(defaultSecurityOptions())
            setAddCacheTtl(86400); setAddCachePathPrefixes(''); setAddCacheAssets(false); setAddGrpcEnabled(false)
            setSslMode('issue'); setSelectedCertDomain(''); setSelectedDnsProviderId(0)
            setAddMessage('')
            setAddAcl(defaultAclBinding())
          }}
          tabs={[
            {
              key: 'basic',
              label: t('hosts.basic'),
              content: (
                <>
                  <div>
                    <label className="text-xs text-muted-foreground">{t('hosts.domainLabel')}</label>
                    <input value={domain} onChange={e => setDomain(e.target.value)}
                      placeholder="example.com" disabled={addSubmitting}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                  </div>
                  {addMode === 'single' && (
                    <div>
                      <label className="text-xs text-muted-foreground">{t('hosts.upstreamAddress')}</label>
                      <div className="mt-1 flex gap-2">
                        <select value={upstreamProto} onChange={e => setUpstreamProto(e.target.value)} disabled={addSubmitting}
                          className="px-3 py-2 text-sm border rounded-md bg-background outline-none">
                          <option value="http">http://</option>
                          <option value="https">https://</option>
                        </select>
                        <input value={upstream} onChange={e => setUpstream(e.target.value)}
                          placeholder="127.0.0.1:8080" disabled={addSubmitting}
                          className="flex-1 px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                      </div>
                      <p className="text-xs text-muted-foreground mt-1">{t('hosts.upstreamSingleHint')}</p>
                    </div>
                  )}
                  <div className="border-t pt-3 mt-1 space-y-2">
                    <div className="flex items-center gap-2">
                      <input type="checkbox" id="add-cache-assets"
                        checked={addCacheAssets} onChange={() => setAddCacheAssets(!addCacheAssets)} disabled={addSubmitting} />
                      <label htmlFor="add-cache-assets" className="text-sm">{t('hosts.cacheAssets')}</label>
                    </div>
                    {addCacheAssets && (
                      <div className="pl-4 space-y-2">
                        <div>
                          <label className="text-xs text-muted-foreground">{t('hosts.cacheTtl')}</label>
                          <input type="number" min="60" max="604800" value={addCacheTtl}
                            onChange={e => setAddCacheTtl(parseInt(e.target.value) || 86400)} disabled={addSubmitting}
                            className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none" />
                          <p className="text-xs text-muted-foreground mt-1">{t('hosts.cacheTtlHint')}</p>
                        </div>
                        <div>
                          <label className="text-xs text-muted-foreground">{t('hosts.cachePathPrefixes')}</label>
                          <input type="text" placeholder="/static/, /assets/" value={addCachePathPrefixes}
                            onChange={e => setAddCachePathPrefixes(e.target.value)} disabled={addSubmitting}
                            className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none" />
                          <p className="text-xs text-muted-foreground mt-1">{t('hosts.cachePathPrefixesHint')}</p>
                        </div>
                      </div>
                    )}
                  </div>
                  <div className="border-t pt-3 mt-1">
                    <div className="flex items-center gap-2">
                      <input type="checkbox" id="add-grpc-enabled"
                        checked={addGrpcEnabled} onChange={() => setAddGrpcEnabled(!addGrpcEnabled)} disabled={addSubmitting} />
                      <label htmlFor="add-grpc-enabled" className="text-sm">{t('hosts.grpcEnabled')}</label>
                    </div>
                    {addGrpcEnabled && (
                      <p className="text-xs text-muted-foreground mt-1 pl-6">{t('hosts.grpcEnabledHint')}</p>
                    )}
                  </div>
                </>
              ),
            },
            ...(addMode === 'multi' ? [{
              key: 'lb',
              label: 'LB',
              content: (
                <div className="space-y-3">
                  <div>
                    <label className="text-xs text-muted-foreground">{t('hosts.upstreamProtocol')}</label>
                    <select value={upstreamProto} onChange={e => setUpstreamProto(e.target.value)} disabled={addSubmitting}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
                      <option value="http">http://</option>
                      <option value="https">https://</option>
                    </select>
                  </div>
                  <div>
                    <label className="text-xs text-muted-foreground">{t('hosts.multiUpstreamAddress')}</label>
                    <input value={addMultiUpstream} onChange={e => setAddMultiUpstream(e.target.value)}
                      placeholder="10.0.0.1:8080, 10.0.0.2:8080" disabled={addSubmitting}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono disabled:opacity-50" />
                    <p className="text-xs text-muted-foreground mt-1">{t('hosts.multiUpstreamHint')}</p>
                  </div>
                  <div>
                    <label className="text-xs text-muted-foreground">{t('hosts.lbPolicy')}</label>
                    <select value={addLbPolicy} onChange={e => setAddLbPolicy(e.target.value)} disabled={addSubmitting}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
                      <option value="random">{t('hosts.lbRandom')}</option>
                      <option value="round_robin">{t('hosts.lbRoundRobin')}</option>
                      <option value="weighted_random">{t('hosts.lbWeightedRandom')}</option>
                      <option value="ip_hash">{t('hosts.lbIpHash')}</option>
                    </select>
                    <p className="text-xs text-muted-foreground mt-1">{t('hosts.lbPolicyHint')}</p>
                  </div>
                  {addLbPolicy === 'weighted_random' && (
                    <div>
                      <label className="text-xs text-muted-foreground">{t('hosts.lbWeights')}</label>
                      <input value={addLbWeights} onChange={e => setAddLbWeights(e.target.value)}
                        placeholder="3,1" disabled={addSubmitting}
                        className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono disabled:opacity-50" />
                      <p className="text-xs text-muted-foreground mt-1">{t('hosts.lbWeightsHint')}</p>
                    </div>
                  )}
                  <div className="border-t pt-3 space-y-2">
                    <div className="flex items-center gap-2">
                      <input type="checkbox" id="add-cb-enabled"
                        checked={addCbEnabled} onChange={() => setAddCbEnabled(!addCbEnabled)} disabled={addSubmitting} />
                      <label htmlFor="add-cb-enabled" className="text-sm">{t('hosts.cbEnabled')}</label>
                    </div>
                    {addCbEnabled && (
                      <>
                        <div className="grid grid-cols-2 gap-2">
                          <div>
                            <label className="text-xs text-muted-foreground">{t('hosts.cbWindowSecs')}</label>
                            <input type="number" min={1} value={addCbWindow} onChange={e => setAddCbWindow(Number(e.target.value))}
                              disabled={addSubmitting}
                              className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                          </div>
                          <div>
                            <label className="text-xs text-muted-foreground">{t('hosts.cbFailurePercent')}</label>
                            <input type="number" min={1} max={100} value={addCbFailurePercent} onChange={e => setAddCbFailurePercent(Number(e.target.value))}
                              disabled={addSubmitting}
                              className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                          </div>
                        </div>
                        <div className="grid grid-cols-3 gap-2">
                          <div>
                            <label className="text-xs text-muted-foreground">{t('hosts.cbMinRequests')}</label>
                            <input type="number" min={1} value={addCbMinRequests} onChange={e => setAddCbMinRequests(Number(e.target.value))}
                              disabled={addSubmitting}
                              className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                          </div>
                          <div>
                            <label className="text-xs text-muted-foreground">{t('hosts.cbRecoverySecs')}</label>
                            <input type="number" min={1} value={addCbRecoverySecs} onChange={e => setAddCbRecoverySecs(Number(e.target.value))}
                              disabled={addSubmitting}
                              className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                          </div>
                          <div>
                            <label className="text-xs text-muted-foreground">{t('hosts.slowStartSecs')}</label>
                            <input type="number" min={1} value={addSlowStartSecs} onChange={e => setAddSlowStartSecs(Number(e.target.value))}
                              disabled={addSubmitting}
                              className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                          </div>
                        </div>
                      </>
                    )}
                  </div>
                  <div className="border-t pt-3">
                    <label className="text-xs text-muted-foreground">{t('hosts.upstreamTimeoutSecs')}</label>
                    <input type="number" min={0} value={addUpstreamTimeout} onChange={e => setAddUpstreamTimeout(Number(e.target.value))}
                      placeholder="0" disabled={addSubmitting}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                    <p className="text-xs text-muted-foreground mt-1">{t('hosts.upstreamTimeoutHint')}</p>
                  </div>
                </div>
              ),
            }] : []),
            {
              key: 'security',
              label: t('hosts.security'),
              content: (
                <>
                  <SecurityOptions value={addSec} onChange={setAddSec} disabled={addSubmitting} showProxyOptions showHsts idPrefix="add-sec" />
                  <CertSelector
                    sslEnabled={addSec.ssl_enabled}
                    sslMode={sslMode}
                    onSslModeChange={setSslMode}
                    selectedCertDomain={selectedCertDomain}
                    onSelectedCertDomainChange={setSelectedCertDomain}
                    selectedDnsProviderId={selectedDnsProviderId}
                    onSelectedDnsProviderIdChange={setSelectedDnsProviderId}
                    certs={certs}
                    dnsProviders={dnsProviders}
                    disabled={addSubmitting}
                  />
                </>
              ),
            },
            {
              key: 'acl',
              label: 'ACL',
              content: (
                <AclBinding value={addAcl} onChange={setAddAcl} disabled={addSubmitting} idPrefix="add-acl" />
              ),
            },
          ]}
        />
      )}

      {editTarget && (
        <TabbedFormDialog
          title={t('hosts.editTitle', { domain: editTarget.domain })}
          submitting={editSubmitting}
          message={editMessage}
          submitLabel={t('hosts.save')}
          submittingLabel={t('hosts.processing')}
          onSubmit={handleEdit}
          onCancel={() => setEditTarget(null)}
          tabs={[
            {
              key: 'basic',
              label: t('hosts.basic'),
              content: (
                <div className="space-y-3">
                  {!editMultiBackend && (
                    <div>
                      <label className="text-xs text-muted-foreground">{t('hosts.upstreamAddress')}</label>
                      <div className="mt-1 flex gap-2">
                        <select value={editUpstreamProto} onChange={e => setEditUpstreamProto(e.target.value)} disabled={editSubmitting || editTarget?.source === 'docker'}
                          className="px-3 py-2 text-sm border rounded-md bg-background outline-none">
                          <option value="http">http://</option>
                          <option value="https">https://</option>
                        </select>
                        <input value={editUpstream} onChange={e => setEditUpstream(e.target.value)} disabled={editSubmitting || editTarget?.source === 'docker'}
                          placeholder="127.0.0.1:8080"
                          className="flex-1 px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                      </div>
                      {editTarget?.source === 'docker' && (
                        <p className="text-xs text-amber-600 mt-1">{t('hosts.dockerDiscoveryHint')}</p>
                      )}
                      {editTarget?.source !== 'docker' && (
                        <p className="text-xs text-muted-foreground mt-1">{t('hosts.upstreamSingleHint')}</p>
                      )}
                    </div>
                  )}
                  {editMultiBackend && (
                    <p className="text-xs text-muted-foreground">{t('hosts.upstreamInLBHint')}</p>
                  )}
                  <div className="border-t pt-3 mt-1 space-y-2">
                    <div className="flex items-center gap-2">
                      <input type="checkbox" id="edit-cache-assets"
                        checked={editTarget.cache_assets} onChange={() => setEditTarget({...editTarget, cache_assets: !editTarget.cache_assets})} disabled={editSubmitting} />
                      <label htmlFor="edit-cache-assets" className="text-sm">{t('hosts.cacheAssets')}</label>
                    </div>
                    {editTarget.cache_assets && (
                      <div className="pl-4 space-y-2">
                        <div>
                          <label className="text-xs text-muted-foreground">{t('hosts.cacheTtl')}</label>
                          <input type="number" min="60" max="604800" value={editCacheTtl}
                            onChange={e => setEditCacheTtl(parseInt(e.target.value) || 86400)} disabled={editSubmitting}
                            className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none" />
                          <p className="text-xs text-muted-foreground mt-1">{t('hosts.cacheTtlHint')}</p>
                        </div>
                        <div>
                          <label className="text-xs text-muted-foreground">{t('hosts.cachePathPrefixes')}</label>
                          <input type="text" placeholder="/static/, /assets/" value={editCachePathPrefixes}
                            onChange={e => setEditCachePathPrefixes(e.target.value)} disabled={editSubmitting}
                            className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none" />
                          <p className="text-xs text-muted-foreground mt-1">{t('hosts.cachePathPrefixesHint')}</p>
                        </div>
                      </div>
                    )}
                  </div>
                  <div className="border-t pt-3 mt-1">
                    <div className="flex items-center gap-2">
                      <input type="checkbox" id="edit-grpc-enabled"
                        checked={editGrpcEnabled} onChange={() => setEditGrpcEnabled(!editGrpcEnabled)} disabled={editSubmitting} />
                      <label htmlFor="edit-grpc-enabled" className="text-sm">{t('hosts.grpcEnabled')}</label>
                    </div>
                    {editGrpcEnabled && (
                      <p className="text-xs text-muted-foreground mt-1 pl-6">{t('hosts.grpcEnabledHint')}</p>
                    )}
                  </div>
                </div>
              ),
            },
            ...(editMultiBackend ? [{
              key: 'lb',
              label: 'LB',
              content: (
                <div className="space-y-3">
                  <div>
                    <label className="text-xs text-muted-foreground">{t('hosts.upstreamProtocol')}</label>
                    <select value={editUpstreamProto} onChange={e => setEditUpstreamProto(e.target.value)} disabled={editSubmitting}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
                      <option value="http">http://</option>
                      <option value="https">https://</option>
                    </select>
                  </div>
                  <div>
                    <label className="text-xs text-muted-foreground">{t('hosts.multiUpstreamAddress')}</label>
                    <input value={editMultiUpstream} onChange={e => setEditMultiUpstream(e.target.value)}
                      placeholder="10.0.0.1:8080, 10.0.0.2:8080" disabled={editSubmitting}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono disabled:opacity-50" />
                    <p className="text-xs text-muted-foreground mt-1">{t('hosts.multiUpstreamHint')}</p>
                  </div>
                  <div>
                    <label className="text-xs text-muted-foreground">{t('hosts.lbPolicy')}</label>
                    <select value={editLbPolicy} onChange={e => setEditLbPolicy(e.target.value)} disabled={editSubmitting}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
                      <option value="random">{t('hosts.lbRandom')}</option>
                      <option value="round_robin">{t('hosts.lbRoundRobin')}</option>
                      <option value="weighted_random">{t('hosts.lbWeightedRandom')}</option>
                      <option value="ip_hash">{t('hosts.lbIpHash')}</option>
                    </select>
                    <p className="text-xs text-muted-foreground mt-1">{t('hosts.lbPolicyHint')}</p>
                  </div>
                  {editLbPolicy === 'weighted_random' && (
                    <div>
                      <label className="text-xs text-muted-foreground">{t('hosts.lbWeights')}</label>
                      <input value={editLbWeights} onChange={e => setEditLbWeights(e.target.value)}
                        placeholder="3,1" disabled={editSubmitting}
                        className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono disabled:opacity-50" />
                      <p className="text-xs text-muted-foreground mt-1">{t('hosts.lbWeightsHint')}</p>
                    </div>
                  )}
                  <div className="border-t pt-3 space-y-2">
                    <div className="flex items-center gap-2">
                      <input type="checkbox" id="edit-cb-enabled"
                        checked={editCbEnabled} onChange={() => setEditCbEnabled(!editCbEnabled)} disabled={editSubmitting} />
                      <label htmlFor="edit-cb-enabled" className="text-sm">{t('hosts.cbEnabled')}</label>
                    </div>
                    {editCbEnabled && (
                      <>
                        <div className="grid grid-cols-2 gap-2">
                          <div>
                            <label className="text-xs text-muted-foreground">{t('hosts.cbWindowSecs')}</label>
                            <input type="number" min={1} value={editCbWindow} onChange={e => setEditCbWindow(Number(e.target.value))}
                              disabled={editSubmitting}
                              className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                          </div>
                          <div>
                            <label className="text-xs text-muted-foreground">{t('hosts.cbFailurePercent')}</label>
                            <input type="number" min={1} max={100} value={editCbFailurePercent} onChange={e => setEditCbFailurePercent(Number(e.target.value))}
                              disabled={editSubmitting}
                              className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                          </div>
                        </div>
                        <div className="grid grid-cols-3 gap-2">
                          <div>
                            <label className="text-xs text-muted-foreground">{t('hosts.cbMinRequests')}</label>
                            <input type="number" min={1} value={editCbMinRequests} onChange={e => setEditCbMinRequests(Number(e.target.value))}
                              disabled={editSubmitting}
                              className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                          </div>
                          <div>
                            <label className="text-xs text-muted-foreground">{t('hosts.cbRecoverySecs')}</label>
                            <input type="number" min={1} value={editCbRecoverySecs} onChange={e => setEditCbRecoverySecs(Number(e.target.value))}
                              disabled={editSubmitting}
                              className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                          </div>
                          <div>
                            <label className="text-xs text-muted-foreground">{t('hosts.slowStartSecs')}</label>
                            <input type="number" min={1} value={editSlowStartSecs} onChange={e => setEditSlowStartSecs(Number(e.target.value))}
                              disabled={editSubmitting}
                              className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                          </div>
                        </div>
                      </>
                    )}
                  </div>
                  <div className="border-t pt-3">
                    <label className="text-xs text-muted-foreground">{t('hosts.upstreamTimeoutSecs')}</label>
                    <input type="number" min={0} value={editUpstreamTimeout} onChange={e => setEditUpstreamTimeout(Number(e.target.value))}
                      placeholder="0" disabled={editSubmitting}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                    <p className="text-xs text-muted-foreground mt-1">{t('hosts.upstreamTimeoutHint')}</p>
                  </div>
                </div>
              ),
            }] : []),
            {
              key: 'security',
              label: t('hosts.security'),
              content: (
                <>
                  <SecurityOptions
                    value={routeEntryToSecurityOptions(editTarget)}
                    onChange={v => {
                      const wasSslEnabled = editTarget.ssl_enabled
                      const newTarget = { ...editTarget, ...v }
                      // 用户新勾选 HTTPS 时，需要选择证书方式
                      if (!wasSslEnabled && v.ssl_enabled) {
                        setEditSslMode('none')
                      }
                      // 用户取消 HTTPS 时，重置为 existing（不需要证书）
                      if (wasSslEnabled && !v.ssl_enabled) {
                        setEditSslMode('existing')
                      }
                      setEditTarget(newTarget)
                    }}
                    disabled={editSubmitting}
                    showProxyOptions
                    showHsts
                    idPrefix="edit-sec"
                  />
                  <CertSelector
                    sslEnabled={editTarget.ssl_enabled}
                    sslMode={editSslMode}
                    onSslModeChange={setEditSslMode}
                    selectedCertDomain={editSelectedCertDomain}
                    onSelectedCertDomainChange={setEditSelectedCertDomain}
                    selectedDnsProviderId={editSelectedDnsProviderId}
                    onSelectedDnsProviderIdChange={setEditSelectedDnsProviderId}
                    certs={certs}
                    dnsProviders={dnsProviders}
                    disabled={editSubmitting}
                    alreadyHasCert={!!editTarget.cert_path}
                  />
                </>
              ),
            },
            {
              key: 'acl',
              label: 'ACL',
              content: (
                <AclBinding domain={editTarget.domain} value={editAcl} onChange={setEditAcl} disabled={editSubmitting} idPrefix="edit-acl" />
              ),
            },
            {
              key: 'location',
              label: 'Location',
              content: (
                <LocationRules domain={editTarget.domain} disabled={editSubmitting} />
              ),
            },
          ]}
        />
      )}

      <DeclareImportDialog
        open={declareOpen}
        onClose={() => setDeclareOpen(false)}
        onImport={async (json) => {
          const parsed = JSON.parse(json)
          const routes: DeclareRouteItem[] = parsed.routes || [parsed]
          const res = await declareRoutes(routes)
          toast.success(t('common.declarativeImportSuccess', { created: res.created, updated: res.updated }))
          if (res.errors?.length) {
            toast.error(t('common.declarativeImportErrors') + ': ' + res.errors.map((e: any) => `${e.domain}: ${e.error}`).join('; '))
          }
          fetchHosts()
        }}
      />

      {deleteTarget && (
        <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
          <div className="bg-background rounded-lg p-6 w-full max-w-sm space-y-4 shadow-lg">
            <h2 className="text-base font-medium">{t('hosts.confirmDelete')}</h2>
            <p className="text-sm text-muted-foreground">{t('hosts.confirmDeleteMsg', { domain: deleteTarget })}</p>
            <div className="flex items-center gap-2 justify-end">
              <button onClick={() => setDeleteTarget(null)}
                className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent">{t('common.cancel')}</button>
              <button onClick={() => handleDelete(deleteTarget)}
                className="px-3 py-1.5 text-sm rounded-md bg-destructive text-destructive-foreground hover:bg-destructive/90">{t('hosts.confirmDeleteBtn')}</button>
            </div>
          </div>
        </div>
      )}

      {/* 金丝雀发布对话框 */}
      {canaryDomain && (
        <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
          <div className="bg-background rounded-lg p-6 w-full max-w-md space-y-4 shadow-lg">
            <h2 className="text-base font-medium">{t('canary.title')} - {canaryDomain}</h2>

            {canaryDetail && canaryDetail.canary_status === 'running' ? (
              /* 运行中：显示进度 */
              <div className="space-y-3">
                <div className="flex items-center justify-between text-sm">
                  <span className="text-muted-foreground">{t('canary.status')}</span>
                  <span className="px-2 py-0.5 rounded-full bg-orange-100 text-orange-700 text-xs">
                    {t('canary.running')}
                  </span>
                </div>
                <div className="flex items-center justify-between text-sm">
                  <span className="text-muted-foreground">{t('canary.targetBackend')}</span>
                  <span className="font-mono text-xs">#{canaryDetail.target_index}</span>
                </div>
                <div className="space-y-1">
                  <div className="flex items-center justify-between text-sm">
                    <span className="text-muted-foreground">{t('canary.currentWeight')}</span>
                    <span className="font-medium">{canaryDetail.current_weight_percent}%</span>
                  </div>
                  <div className="w-full bg-gray-200 rounded-full h-2">
                    <div
                      className="bg-orange-500 h-2 rounded-full transition-all duration-500"
                      style={{ width: `${canaryDetail.current_weight_percent}%` }}
                    />
                  </div>
                </div>
                <div className="flex items-center justify-between text-sm">
                  <span className="text-muted-foreground">{t('canary.range')}</span>
                  <span>{canaryDetail.start_percent}% → {canaryDetail.end_percent}%</span>
                </div>
                <div className="flex items-center justify-between text-sm">
                  <span className="text-muted-foreground">{t('canary.duration')}</span>
                  <span>{canaryDetail.duration_secs}s</span>
                </div>
                <div className="space-y-1">
                  <div className="flex items-center justify-between text-sm">
                    <span className="text-muted-foreground">{t('canary.errorRate')}</span>
                    <span className={canaryDetail.target_error_rate.error_rate_percent >= canaryDetail.error_threshold_percent ? 'text-red-600 font-medium' : ''}>
                      {canaryDetail.target_error_rate.error_rate_percent}%
                      <span className="text-muted-foreground text-xs ml-1">/ {canaryDetail.error_threshold_percent}%</span>
                    </span>
                  </div>
                  <div className="w-full bg-gray-200 rounded-full h-2">
                    <div
                      className={`h-2 rounded-full transition-all duration-500 ${canaryDetail.target_error_rate.error_rate_percent >= canaryDetail.error_threshold_percent ? 'bg-red-500' : 'bg-green-500'}`}
                      style={{ width: `${Math.min(100, (canaryDetail.target_error_rate.error_rate_percent / canaryDetail.error_threshold_percent) * 100)}%` }}
                    />
                  </div>
                  <div className="text-xs text-muted-foreground">
                    {canaryDetail.target_error_rate.total_requests} {t('canary.requestsSampled')}
                  </div>
                </div>
                <div className="flex gap-2 pt-2">
                  <button onClick={handleCanaryStop}
                    disabled={canarySubmitting}
                    className="flex-1 px-3 py-1.5 text-sm rounded-md border hover:bg-accent disabled:opacity-50">
                    {t('canary.stop')}
                  </button>
                  <button onClick={() => handleCanaryRollback(canaryDomain)}
                    disabled={canarySubmitting}
                    className="flex-1 px-3 py-1.5 text-sm rounded-md bg-destructive text-destructive-foreground hover:bg-destructive/90 disabled:opacity-50">
                    {t('canary.rollback')}
                  </button>
                </div>
              </div>
            ) : (
              /* 未启动：配置表单 */
              <div className="space-y-3">
                <div>
                  <label className="text-xs text-muted-foreground">{t('canary.targetBackend')}</label>
                  <select value={canaryTargetIdx} onChange={e => setCanaryTargetIdx(parseInt(e.target.value))}
                    className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
                    {(() => {
                      const h = hosts.find(h => h.domain === canaryDomain)
                      if (!h) return null
                      const targets = h.upstream.split(',').map(s => s.trim()).filter(Boolean)
                      return targets.map((t, i) => (
                        <option key={i} value={i}>#{i} - {t}</option>
                      ))
                    })()}
                  </select>
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="text-xs text-muted-foreground">{t('canary.startPercent')}</label>
                    <input type="number" min="1" max="100" value={canaryStartPct}
                      onChange={e => setCanaryStartPct(parseInt(e.target.value) || 5)}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none" />
                  </div>
                  <div>
                    <label className="text-xs text-muted-foreground">{t('canary.endPercent')}</label>
                    <input type="number" min="1" max="100" value={canaryEndPct}
                      onChange={e => setCanaryEndPct(parseInt(e.target.value) || 100)}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none" />
                  </div>
                </div>
                <div>
                  <label className="text-xs text-muted-foreground">{t('canary.durationSecs')}</label>
                  <input type="number" min="60" value={canaryDuration}
                    onChange={e => setCanaryDuration(parseInt(e.target.value) || 600)}
                    className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none" />
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="text-xs text-muted-foreground">{t('canary.errorThreshold')}</label>
                    <input type="number" min="1" max="100" value={canaryErrorThreshold}
                      onChange={e => setCanaryErrorThreshold(parseInt(e.target.value) || 5)}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none" />
                  </div>
                  <div>
                    <label className="text-xs text-muted-foreground">{t('canary.minRequests')}</label>
                    <input type="number" min="1" max="100" value={canaryMinRequests}
                      onChange={e => setCanaryMinRequests(parseInt(e.target.value) || 3)}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none" />
                  </div>
                </div>
                <button onClick={handleCanaryStart}
                  disabled={canarySubmitting}
                  className="w-full px-3 py-1.5 text-sm rounded-md bg-orange-600 text-white hover:bg-orange-700 disabled:opacity-50">
                  {canarySubmitting ? '...' : t('canary.start')}
                </button>
              </div>
            )}

            {canaryMessage && (
              <p className="text-xs text-muted-foreground">{canaryMessage}</p>
            )}

            <div className="flex justify-end">
              <button onClick={() => { setCanaryDomain(null); setCanaryDetail(null); setCanaryMessage('') }}
                className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent">{t('common.close')}</button>
            </div>
          </div>
        </div>
      )}

      <AcmeEmailDialog />

      {statsDomain && (
        <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
          <div className="bg-background rounded-lg p-6 w-full max-w-md shadow-lg space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-base font-medium">{t('hosts.routeStats')}: {statsDomain}</h2>
              <button onClick={closeStats} className="text-muted-foreground hover:text-foreground text-lg">&times;</button>
            </div>
            <div className="space-y-3">
              {statsData ? (
                <>
                  <div className="grid grid-cols-2 gap-3">
                    <div className="bg-muted/50 rounded-md p-3">
                      <div className="text-xs text-muted-foreground">{t('hosts.statsRequests')}</div>
                      <div className="text-lg font-semibold">{statsData.requests.toLocaleString()}</div>
                    </div>
                    <div className="bg-muted/50 rounded-md p-3">
                      <div className="text-xs text-muted-foreground">{t('hosts.statsErrors')}</div>
                      <div className="text-lg font-semibold">{statsData.errors.toLocaleString()}</div>
                    </div>
                    <div className="bg-muted/50 rounded-md p-3">
                      <div className="text-xs text-muted-foreground">{t('hosts.statsBytesSent')}</div>
                      <div className="text-lg font-semibold">{formatBytes(statsData.bytes_sent)}</div>
                    </div>
                    <div className="bg-muted/50 rounded-md p-3">
                      <div className="text-xs text-muted-foreground">{t('hosts.statsBytesReceived')}</div>
                      <div className="text-lg font-semibold">{formatBytes(statsData.bytes_received)}</div>
                    </div>
                    <div className="bg-muted/50 rounded-md p-3">
                      <div className="text-xs text-muted-foreground">{t('hosts.statsErrorRate')}</div>
                      <div className={`text-lg font-semibold ${statsData.error_rate > 5 ? 'text-destructive' : statsData.error_rate > 0 ? 'text-amber-600' : 'text-green-600'}`}>
                        {statsData.error_rate.toFixed(1)}%
                      </div>
                    </div>
                    <div className="bg-muted/50 rounded-md p-3">
                      <div className="text-xs text-muted-foreground">{t('hosts.statsAvgLatency')}</div>
                      <div className={`text-lg font-semibold ${statsData.avg_latency_ms > 1000 ? 'text-destructive' : statsData.avg_latency_ms > 200 ? 'text-amber-600' : 'text-green-600'}`}>
                        {statsData.avg_latency_ms < 1 ? '0' : statsData.avg_latency_ms.toFixed(1)} ms
                      </div>
                    </div>
                  </div>
                  <div className="text-xs text-muted-foreground text-center">{t('hosts.statsAutoRefresh')}</div>
                </>
              ) : (
                <div className="text-center text-muted-foreground py-6">{t('hosts.statsNoData')}</div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
