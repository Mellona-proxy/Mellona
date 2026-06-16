import { createFileRoute } from '@tanstack/react-router'
import { useEffect, useState } from 'react'
import { getRoutes, addRoute, updateRoute, deleteRoute, issueCert, issueCertDns, declareRoutes, exportDeclarative } from '@/lib/api'
import type { RouteEntry, UpdateRouteReq, DeclareRouteItem } from '@/lib/api'
import { CertSelector } from '@/components/cert-selector'
import type { SslMode } from '@/components/cert-selector'
import { SecurityOptions, defaultSecurityOptions, routeEntryToSecurityOptions } from '@/components/security-options'
import { waitForCert, issueAndWait } from '@/lib/cert-utils'
import { useCertData } from '@/lib/use-cert-data'
import type { SecurityOptionsState } from '@/components/security-options'
import { AclBinding, defaultAclBinding, saveAclBinding } from '@/components/acl-binding'
import type { AclBindingState } from '@/components/acl-binding'
import { TabbedFormDialog } from '@/components/form-dialog'
import { useI18n } from '@/i18n'
import { useAcmeEmailGuard } from '@/hooks/useAcmeEmailGuard'
import { StatusDot } from '@/components/status-dot'
import { DeclareImportDialog } from '@/components/declare-import-dialog'
import { toast } from 'sonner'

export const Route = createFileRoute('/redirects')({
  component: Redirects,
})

function useStatusCodes(t: (key: string) => string) {
  return [
    { value: 301, label: t('redirects.301') },
    { value: 302, label: t('redirects.302') },
    { value: 307, label: t('redirects.307') },
    { value: 308, label: t('redirects.308') },
  ]
}

function Redirects() {
  const { t } = useI18n()
  const STATUS_CODES = useStatusCodes(t)
  const [redirects, setRedirects] = useState<RouteEntry[]>([])
  const { certs, dnsProviders, refreshCerts } = useCertData()
  const [loadError, setLoadError] = useState('')
  const [open, setOpen] = useState(false)
  const [domain, setDomain] = useState('')
  const [forwardScheme, setForwardScheme] = useState('')
  const [forwardDomain, setForwardDomain] = useState('')
  const [statusCode, setStatusCode] = useState(301)
  const [preservePath, setPreservePath] = useState(true)
  const [addSec, setAddSec] = useState<SecurityOptionsState>(defaultSecurityOptions())
  const [sslMode, setSslMode] = useState<SslMode>('issue')
  const [selectedCertDomain, setSelectedCertDomain] = useState('')
  const [selectedDnsProviderId, setSelectedDnsProviderId] = useState(0)
  const [addSubmitting, setAddSubmitting] = useState(false)
  const [addMessage, setAddMessage] = useState('')
  const [addAcl, setAddAcl] = useState<AclBindingState>(defaultAclBinding())

  const [editTarget, setEditTarget] = useState<RouteEntry | null>(null)
  const [editForwardScheme, setEditForwardScheme] = useState('')
  const [editForwardDomain, setEditForwardDomain] = useState('')
  const [editStatusCode, setEditStatusCode] = useState(301)
  const [editPreservePath, setEditPreservePath] = useState(true)
  const [editSslMode, setEditSslMode] = useState<SslMode>('issue')
  const [editSelectedCertDomain, setEditSelectedCertDomain] = useState('')
  const [editSelectedDnsProviderId, setEditSelectedDnsProviderId] = useState(0)
  const [editSubmitting, setEditSubmitting] = useState(false)
  const [editMessage, setEditMessage] = useState('')
  const [editAcl, setEditAcl] = useState<AclBindingState>(defaultAclBinding())

  const { checkAcmeEmail, AcmeEmailDialog } = useAcmeEmailGuard()

  const [deleteTarget, setDeleteTarget] = useState<string | null>(null)
  // 声明式导入
  const [declareOpen, setDeclareOpen] = useState(false)

  async function fetchRedirects() {
    try {
      const data = await getRoutes('redirect')
      setRedirects(data.items || [])
      setLoadError('')
    } catch (err: any) {
      setLoadError(err.message)
    }
  }

  useEffect(() => {
    fetchRedirects()
  }, [])


  function resetAddForm() {
    setDomain(''); setForwardScheme(''); setForwardDomain('')
    setStatusCode(301); setPreservePath(true)
    setAddSec(defaultSecurityOptions()); setSslMode('issue'); setSelectedCertDomain('')
    setAddMessage(''); setAddAcl(defaultAclBinding())
  }

  async function handleAdd() {
    if (!domain.trim()) { toast.error(t('redirects.domainRequired')); return }
    if (!domain.includes('.')) { toast.error(t('redirects.domainFormatError')); return }
    if (!forwardDomain.trim()) { toast.error(t('redirects.targetDomainRequired')); return }

    // 启用 HTTPS 且自动签发时，预检查 ACME 邮箱
    if (addSec.ssl_enabled && (sslMode === 'issue' || sslMode === 'dns-01')) {
      if (!(await checkAcmeEmail())) return
    }
    if (addSec.ssl_enabled && sslMode === 'dns-01' && !selectedDnsProviderId) {
      toast.error(t('certs.dnsProviderRequired'))
      return
    }
    if (addSec.ssl_enabled && sslMode === 'existing' && !selectedCertDomain) {
      toast.error(t('certSelector.selectCert'))
      return
    }

    setAddSubmitting(true)
    setAddMessage('')

    try {
      if (addSec.ssl_enabled && (sslMode === 'issue' || sslMode === 'dns-01')) {
        const entry: RouteEntry = {
          domain: domain.trim(), route_type: 'redirect', upstream: '',
          forward_scheme: forwardScheme, forward_domain: forwardDomain.trim(),
          redirect_status_code: statusCode, preserve_path: preservePath,
          custom_content: '', custom_headers: '',
          url_rewrite_pattern: '', url_rewrite_replacement: '',
          conditional_header_name: '', conditional_header_value: '',
          ssl_enabled: false, force_https: addSec.force_https,
          hsts: false, hsts_subdomains: false, hsts_preload: false,
          cache_assets: false, cache_ttl_seconds: 86400, cache_path_prefixes: [], min_http_version: '1.0',
          cert_path: null, key_path: null, custom_content_type: 'inline',
          ssl_verify: true,
          enable_x_content_type_options: addSec.enable_x_content_type_options,
          enable_x_frame_options: addSec.enable_x_frame_options,
          enable_referrer_policy: addSec.enable_referrer_policy,
          lb_policy: 'round_robin',
          lb_weights: '',
          circuit_breaker_enabled: true, cb_window_secs: 30, cb_failure_percent: 50,
          cb_min_requests: 5, cb_recovery_secs: 30, slow_start_secs: 30,
          upstream_timeout_secs: 0, multi_backend: false,
          ssl_cert_id: null,
          enabled: true,
        }
        await addRoute(entry)

        const ok = await issueAndWait(
          domain.trim(), sslMode, selectedDnsProviderId,
          { issuing: t('redirects.issuingCert'), success: t('redirects.certIssueSuccess') },
          setAddMessage,
        )
        if (!ok) {
          toast.error(t('redirects.certIssueFailed'))
          fetchRedirects()
          setAddSubmitting(false)
          return
        }
      } else if (addSec.ssl_enabled && sslMode === 'existing' && selectedCertDomain) {
        const cert = certs.find(c => c.domain === selectedCertDomain)
        if (!cert || !cert.key_path) {
          toast.error(t('redirects.certNoKey'))
          setAddSubmitting(false)
          return
        }
        await addRoute({
          domain: domain.trim(), route_type: 'redirect', upstream: '',
          forward_scheme: forwardScheme, forward_domain: forwardDomain.trim(),
          redirect_status_code: statusCode, preserve_path: preservePath,
          custom_content: '', custom_headers: '',
          url_rewrite_pattern: '', url_rewrite_replacement: '',
          conditional_header_name: '', conditional_header_value: '',
          ssl_enabled: true, force_https: addSec.force_https,
          hsts: false, hsts_subdomains: false, hsts_preload: false,
          cache_assets: false, cache_ttl_seconds: 86400, cache_path_prefixes: [], min_http_version: '1.0',
          cert_path: cert.cert_path, key_path: cert.key_path, custom_content_type: 'inline',
          ssl_verify: true,
          enable_x_content_type_options: addSec.enable_x_content_type_options,
          enable_x_frame_options: addSec.enable_x_frame_options,
          enable_referrer_policy: addSec.enable_referrer_policy,
          lb_policy: 'round_robin',
          lb_weights: '',
          circuit_breaker_enabled: true, cb_window_secs: 30, cb_failure_percent: 50,
          cb_min_requests: 5, cb_recovery_secs: 30, slow_start_secs: 30,
          upstream_timeout_secs: 0, multi_backend: false,
          ssl_cert_id: cert.id,
          enabled: true,
        })
      } else {
        await addRoute({
          domain: domain.trim(), route_type: 'redirect', upstream: '',
          forward_scheme: forwardScheme, forward_domain: forwardDomain.trim(),
          redirect_status_code: statusCode, preserve_path: preservePath,
          custom_content: '', custom_headers: '',
          url_rewrite_pattern: '', url_rewrite_replacement: '',
          conditional_header_name: '', conditional_header_value: '',
          ssl_enabled: addSec.ssl_enabled, force_https: addSec.force_https,
          hsts: false, hsts_subdomains: false, hsts_preload: false,
          cache_assets: false, cache_ttl_seconds: 86400, cache_path_prefixes: [], min_http_version: '1.0',
          cert_path: null, key_path: null, custom_content_type: 'inline',
          ssl_verify: true,
          enable_x_content_type_options: addSec.enable_x_content_type_options,
          enable_x_frame_options: addSec.enable_x_frame_options,
          enable_referrer_policy: addSec.enable_referrer_policy,
          lb_policy: 'round_robin',
          lb_weights: '',
          circuit_breaker_enabled: true, cb_window_secs: 30, cb_failure_percent: 50,
          cb_min_requests: 5, cb_recovery_secs: 30, slow_start_secs: 30,
          upstream_timeout_secs: 0, multi_backend: false,
          ssl_cert_id: null,
          enabled: true,
        })
      }

      setOpen(false)
      resetAddForm()
      try { await saveAclBinding(domain.trim(), addAcl) } catch (e: any) { console.error('ACL 保存失败:', e) }
      fetchRedirects()
      refreshCerts()
    } catch (err: any) {
      toast.error(err.message)
    }
    setAddSubmitting(false)
  }

  function openEdit(r: RouteEntry) {
    setEditTarget({ ...r })
    setEditForwardScheme(r.forward_scheme || '')
    setEditForwardDomain(r.forward_domain || '')
    setEditStatusCode(r.redirect_status_code || 301)
    setEditPreservePath(r.preserve_path)
    setEditSslMode(r.ssl_enabled ? (r.cert_path ? 'existing' : 'none') : 'existing')
    setEditSelectedCertDomain('')
    setEditSelectedDnsProviderId(0)
    setEditMessage('')
    setEditAcl(defaultAclBinding())
  }

  async function handleEdit() {
    if (!editTarget) return
    if (!editForwardDomain.trim()) { toast.error(t('redirects.targetDomainRequired')); return }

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
        forward_scheme: editForwardScheme,
        forward_domain: editForwardDomain.trim(),
        redirect_status_code: editStatusCode,
        preserve_path: editPreservePath,
        ssl_enabled: editTarget.ssl_enabled,
        force_https: editTarget.force_https,
        enable_x_content_type_options: editTarget.enable_x_content_type_options,
        enable_x_frame_options: editTarget.enable_x_frame_options,
        enable_referrer_policy: editTarget.enable_referrer_policy,
      }

      if (editTarget.ssl_enabled && editSslMode === 'issue' && !editTarget.cert_path) {
        setEditMessage(t('redirects.issuingCert'))
        await issueCert(editTarget.domain)
        const result = await waitForCert(editTarget.domain)
        if (result === 'success') {
          req.ssl_enabled = true
        } else {
          toast.error(t('redirects.certIssueFailed'))
          setEditSubmitting(false)
          setEditMessage('')
          return
        }
      } else if (editTarget.ssl_enabled && editSslMode === 'dns-01' && !editTarget.cert_path) {
        setEditMessage(t('redirects.issuingCert'))
        await issueCertDns(editTarget.domain, editSelectedDnsProviderId)
        const result = await waitForCert(editTarget.domain)
        if (result === 'success') {
          req.ssl_enabled = true
        } else {
          toast.error(t('redirects.certIssueFailed'))
          setEditSubmitting(false)
          setEditMessage('')
          return
        }
      } else if (editTarget.ssl_enabled && editSslMode === 'existing' && editSelectedCertDomain) {
        const cert = certs.find(c => c.domain === editSelectedCertDomain)
        if (!cert || !cert.key_path) {
          toast.error(t('redirects.certNoKey'))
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
      setEditTarget(null)
      setEditAcl(defaultAclBinding())
      fetchRedirects()
      refreshCerts()
    } catch (err: any) {
      toast.error(err.message)
    }
    setEditSubmitting(false)
  }

  async function handleDelete(d: string) {
    try {
      await deleteRoute(d)
      setDeleteTarget(null)
      fetchRedirects()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  async function handleExportRoute(r: RouteEntry) {
    try {
      const data = await exportDeclarative()
      const route = data.routes.find(rt => rt.domain === r.domain)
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

  async function handleToggle(r: RouteEntry) {
    try {
      await updateRoute(r.domain, { enabled: !r.enabled })
      fetchRedirects()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  function formatTarget(r: RouteEntry) {
    const scheme = r.forward_scheme || ''
    if (scheme) return `${scheme}://${r.forward_domain}`
    return r.forward_domain
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-sm font-medium">{t('redirects.title')}</h1>
        <div className="flex gap-2">
          <button onClick={() => setOpen(true)}
            className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90">
            {t('redirects.addRedirect')}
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
            <th className="pb-2 px-2 pl-6 font-medium">{t('redirects.domain')}</th>
            <th className="pb-2 px-2 font-medium">{t('redirects.target')}</th>
            <th className="pb-2 px-2 font-medium">{t('redirects.statusCode')}</th>
            <th className="pb-2 px-2 font-medium">{t('redirects.path')}</th>
            <th className="pb-2 px-2 font-medium">SSL</th>
            <th className="pb-2 px-2 font-medium">{t('hosts.status')}</th>
            <th className="pb-2 px-2"></th>
          </tr>
        </thead>
        <tbody>
          {redirects.map(r => (
            <tr key={r.domain} className="border-b last:border-0">
              <td className="py-3 px-2 font-medium">
                <div className="flex items-center gap-2">
                  <StatusDot active={r.enabled} />
                  {r.domain}
                </div>
              </td>
              <td className="py-3 px-2 text-muted-foreground font-mono text-xs whitespace-nowrap">{formatTarget(r)}</td>
              <td className="py-3 px-2">
                <span className="text-xs px-2 py-0.5 rounded-full bg-orange-100 text-orange-700 whitespace-nowrap">
                  {r.redirect_status_code}
                </span>
              </td>
              <td className="py-3 px-2 text-xs text-muted-foreground whitespace-nowrap">
                {r.preserve_path ? t('redirects.preserve') : t('redirects.notPreserve')}
              </td>
              <td className="py-3 px-2">
                <span className={`text-xs px-2 py-0.5 rounded-full whitespace-nowrap ${r.ssl_enabled ? 'bg-green-100 text-green-700' : 'bg-gray-100 text-gray-600'}`}>
                  {r.ssl_enabled ? 'HTTPS' : 'HTTP'}
                </span>
              </td>
              <td className="py-3 px-2">
                <span className={`text-xs px-2 py-0.5 rounded-full whitespace-nowrap ${r.enabled ? 'bg-blue-100 text-blue-700' : 'bg-gray-100 text-gray-500'}`}>
                  {r.enabled ? t('hosts.running') : t('hosts.stopped')}
                </span>
              </td>
              <td className="py-3 px-2 text-right space-x-3 whitespace-nowrap">
                <button onClick={() => handleToggle(r)} className="text-xs text-muted-foreground hover:underline">
                  {r.enabled ? t('hosts.disable') : t('hosts.enable')}
                </button>
                <button onClick={() => openEdit(r)} className="text-xs text-muted-foreground hover:underline">{t('common.edit')}</button>
                <button onClick={() => handleExportRoute(r)} className="text-xs text-muted-foreground hover:underline">{t('common.exportRoute')}</button>
                <button onClick={() => setDeleteTarget(r.domain)} className="text-xs text-destructive hover:underline">{t('common.delete')}</button>
              </td>
            </tr>
          ))}
          {redirects.length === 0 && (
            <tr><td colSpan={7} className="py-8 text-center text-muted-foreground">{t('redirects.noRules')}</td></tr>
          )}
        </tbody>
      </table>
      </div>

      {open && (
        <TabbedFormDialog
          title={t('redirects.addRedirectTitle')}
          submitting={addSubmitting}
          message={addMessage}
          onSubmit={handleAdd}
          onCancel={() => { setOpen(false); resetAddForm() }}
          tabs={[
            {
              key: 'basic',
              label: t('redirects.basic'),
              content: (
                <>
                  <div>
                    <label className="text-xs text-muted-foreground">{t('redirects.domainLabel')}</label>
                    <input value={domain} onChange={e => setDomain(e.target.value)}
                      placeholder="old.example.com" disabled={addSubmitting}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                  </div>
                  <div>
                    <label className="text-xs text-muted-foreground">{t('redirects.targetProtocol')}</label>
                    <select value={forwardScheme} onChange={e => setForwardScheme(e.target.value)} disabled={addSubmitting}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
                      <option value="">{t('redirects.followRequest')}</option>
                      <option value="http">HTTP</option>
                      <option value="https">HTTPS</option>
                    </select>
                  </div>
                  <div>
                    <label className="text-xs text-muted-foreground">{t('redirects.targetDomain')} <span className="text-destructive">*</span></label>
                    <input value={forwardDomain} onChange={e => setForwardDomain(e.target.value)}
                      placeholder="new.example.com" disabled={addSubmitting}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                  </div>
                  <div>
                    <label className="text-xs text-muted-foreground">{t('redirects.statusCodeLabel')}</label>
                    <select value={statusCode} onChange={e => setStatusCode(Number(e.target.value))} disabled={addSubmitting}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
                      {STATUS_CODES.map(sc => (
                        <option key={sc.value} value={sc.value}>{sc.label}</option>
                      ))}
                    </select>
                  </div>
                  <div className="flex items-center gap-2">
                    <input type="checkbox" id="add-preserve" checked={preservePath} onChange={e => setPreservePath(e.target.checked)} disabled={addSubmitting} />
                    <label htmlFor="add-preserve" className="text-sm">{t('redirects.preservePath')}</label>
                  </div>
                </>
              ),
            },
            {
              key: 'security',
              label: t('hosts.security'),
              content: (
                <>
                  <SecurityOptions value={addSec} onChange={setAddSec} disabled={addSubmitting} showProxyOptions={false} showHsts={false} idPrefix="add-sec" />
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
          title={t('redirects.editTitle', { domain: editTarget.domain })}
          submitting={editSubmitting}
          message={editMessage}
          submitLabel={t('redirects.save')}
          submittingLabel={t('redirects.processing')}
          onSubmit={handleEdit}
          onCancel={() => setEditTarget(null)}
          tabs={[
            {
              key: 'basic',
              label: t('redirects.basic'),
              content: (
                <>
                  <div>
                    <label className="text-xs text-muted-foreground">{t('redirects.targetProtocol')}</label>
                    <select value={editForwardScheme} onChange={e => setEditForwardScheme(e.target.value)} disabled={editSubmitting}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
                      <option value="">{t('redirects.followRequest')}</option>
                      <option value="http">HTTP</option>
                      <option value="https">HTTPS</option>
                    </select>
                  </div>
                  <div>
                    <label className="text-xs text-muted-foreground">{t('redirects.targetDomain')} <span className="text-destructive">*</span></label>
                    <input value={editForwardDomain} onChange={e => setEditForwardDomain(e.target.value)}
                      placeholder="new.example.com" disabled={editSubmitting}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                  </div>
                  <div>
                    <label className="text-xs text-muted-foreground">{t('redirects.statusCodeLabel')}</label>
                    <select value={editStatusCode} onChange={e => setEditStatusCode(Number(e.target.value))} disabled={editSubmitting}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
                      {STATUS_CODES.map(sc => (
                        <option key={sc.value} value={sc.value}>{sc.label}</option>
                      ))}
                    </select>
                  </div>
                  <div className="flex items-center gap-2">
                    <input type="checkbox" id="edit-preserve" checked={editPreservePath} onChange={e => setEditPreservePath(e.target.checked)} disabled={editSubmitting} />
                    <label htmlFor="edit-preserve" className="text-sm">{t('redirects.preservePath')}</label>
                  </div>
                </>
              ),
            },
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
                      if (!wasSslEnabled && v.ssl_enabled) setEditSslMode('none')
                      if (wasSslEnabled && !v.ssl_enabled) setEditSslMode('existing')
                      setEditTarget(newTarget)
                    }}
                    disabled={editSubmitting}
                    showProxyOptions={false}
                    showHsts={false}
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
          fetchRedirects()
        }}
      />

      {deleteTarget && (
        <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
          <div className="bg-background rounded-lg p-6 w-full max-w-sm space-y-4 shadow-lg">
            <h2 className="text-base font-medium">{t('redirects.confirmDelete')}</h2>
            <p className="text-sm text-muted-foreground">{t('redirects.confirmDeleteMsg', { domain: deleteTarget })}</p>
            <div className="flex items-center gap-2 justify-end">
              <button onClick={() => setDeleteTarget(null)}
                className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent">{t('common.cancel')}</button>
              <button onClick={() => handleDelete(deleteTarget)}
                className="px-3 py-1.5 text-sm rounded-md bg-destructive text-destructive-foreground hover:bg-destructive/90">{t('redirects.confirmDeleteBtn')}</button>
            </div>
          </div>
        </div>
      )}

      <AcmeEmailDialog />
    </div>
  )
}
