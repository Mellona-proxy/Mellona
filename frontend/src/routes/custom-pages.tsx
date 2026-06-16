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

export const Route = createFileRoute('/custom-pages')({
  component: CustomPages,
})

function defaultHtml(t: (key: string, params?: Record<string, string | number>) => string) {
  return `<html>\n<head><title>${t('customPages.defaultHtmlTitle')}</title></head>\n<body>\n  <h1>${t('customPages.defaultHtmlHeading')}</h1>\n  <p>${t('customPages.defaultHtmlBody')}</p>\n</body>\n</html>`
}

type ContentType = 'inline' | 'file'

function CustomPages() {
  const { t } = useI18n()
  const [pages, setPages] = useState<RouteEntry[]>([])
  const { certs, dnsProviders, refreshCerts } = useCertData()
  const [loadError, setLoadError] = useState('')
  const [open, setOpen] = useState(false)
  const [domain, setDomain] = useState('')
  const [contentType, setContentType] = useState<ContentType>('inline')
  const [customContent, setCustomContent] = useState(defaultHtml(t))
  const [customHeaders, setCustomHeaders] = useState('')
  const [addSec, setAddSec] = useState<SecurityOptionsState>(defaultSecurityOptions())
  const [sslMode, setSslMode] = useState<SslMode>('issue')
  const [selectedCertDomain, setSelectedCertDomain] = useState('')
  const [selectedDnsProviderId, setSelectedDnsProviderId] = useState(0)
  const [addSubmitting, setAddSubmitting] = useState(false)
  const [addMessage, setAddMessage] = useState('')
  const [addAcl, setAddAcl] = useState<AclBindingState>(defaultAclBinding())

  const [editTarget, setEditTarget] = useState<RouteEntry | null>(null)
  const [editContentType, setEditContentType] = useState<ContentType>('inline')
  const [editCustomContent, setEditCustomContent] = useState('')
  const [editCustomHeaders, setEditCustomHeaders] = useState('')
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

  const [previewContent, setPreviewContent] = useState<string | null>(null)

  async function fetchPages() {
    try {
      const data = await getRoutes('custom')
      setPages(data.items || [])
      setLoadError('')
    } catch (err: any) {
      setLoadError(err.message)
    }
  }

  useEffect(() => {
    fetchPages()
  }, [])


  function resetAddForm() {
    setDomain(''); setContentType('inline'); setCustomContent(defaultHtml(t)); setCustomHeaders('')
    setAddSec(defaultSecurityOptions()); setSslMode('issue'); setSelectedCertDomain('')
    setAddMessage(''); setAddAcl(defaultAclBinding())
  }

  function buildCustomEntry(overrides: Partial<RouteEntry> = {}): RouteEntry {
    return {
      domain: domain.trim(),
      route_type: 'custom',
      upstream: '',
      forward_scheme: '',
      forward_domain: '',
      redirect_status_code: 301,
      preserve_path: true,
      custom_content: customContent,
      custom_content_type: contentType,
      custom_headers: customHeaders.trim(),
      url_rewrite_pattern: '',
      url_rewrite_replacement: '',
      conditional_header_name: '',
      conditional_header_value: '',
      ssl_enabled: addSec.ssl_enabled,
      force_https: addSec.force_https,
      hsts: false, hsts_subdomains: false, hsts_preload: false,
      cache_assets: false,
      cache_ttl_seconds: 86400,
      cache_path_prefixes: [],
      min_http_version: '1.0',
      cert_path: null,
      key_path: null,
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
      ...overrides,
    }
  }

  async function handleAdd() {
    if (!domain.trim()) { toast.error(t('customPages.domainRequired')); return }
    if (!domain.includes('.')) { toast.error(t('customPages.domainFormatError')); return }
    if (!customContent.trim()) {
      toast.error(contentType === 'inline' ? t('customPages.contentRequired') : t('customPages.filePathRequired'))
      return
    }

    if (customHeaders.trim()) {
      try {
        JSON.parse(customHeaders.trim())
      } catch {
        toast.error(t('customPages.invalidHeaders'))
        return
      }
    }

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
        const entry = buildCustomEntry({ ssl_enabled: false })
        await addRoute(entry)

        const ok = await issueAndWait(
          domain.trim(), sslMode, selectedDnsProviderId,
          { issuing: t('customPages.issuingCert'), success: t('customPages.certIssueSuccess') },
          setAddMessage,
        )
        if (!ok) {
          toast.error(t('customPages.certIssueFailed'))
          fetchPages()
          setAddSubmitting(false)
          return
        }
      } else if (addSec.ssl_enabled && sslMode === 'existing' && selectedCertDomain) {
        const cert = certs.find(c => c.domain === selectedCertDomain)
        if (!cert || !cert.key_path) {
          toast.error(t('customPages.certNoKey'))
          setAddSubmitting(false)
          return
        }
        await addRoute(buildCustomEntry({
          ssl_enabled: true,
          cert_path: cert.cert_path,
          key_path: cert.key_path,
          ssl_cert_id: cert.id,
        }))
      } else {
        await addRoute(buildCustomEntry())
      }

      setOpen(false)
      resetAddForm()
      try { await saveAclBinding(domain.trim(), addAcl) } catch (e: any) { console.error('ACL 保存失败:', e) }
      fetchPages()
      refreshCerts()
    } catch (err: any) {
      toast.error(err.message)
    }
    setAddSubmitting(false)
  }

  function openEdit(r: RouteEntry) {
    setEditTarget({ ...r })
    setEditContentType((r.custom_content_type as ContentType) || 'inline')
    setEditCustomContent(r.custom_content || '')
    setEditCustomHeaders(r.custom_headers || '')
    setEditSslMode(r.ssl_enabled ? (r.cert_path ? 'existing' : 'none') : 'existing')
    setEditSelectedCertDomain('')
    setEditSelectedDnsProviderId(0)
    setEditMessage('')
    setEditAcl(defaultAclBinding())
  }

  async function handleEdit() {
    if (!editTarget) return
    if (!editCustomContent.trim()) {
      toast.error(editContentType === 'inline' ? t('customPages.contentRequired') : t('customPages.filePathRequired'))
      return
    }

    if (editCustomHeaders.trim()) {
      try {
        JSON.parse(editCustomHeaders.trim())
      } catch {
        toast.error(t('customPages.invalidHeadersShort'))
        return
      }
    }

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
        custom_content: editCustomContent,
        custom_content_type: editContentType,
        custom_headers: editCustomHeaders.trim(),
        ssl_enabled: editTarget.ssl_enabled,
        force_https: editTarget.force_https,
        enable_x_content_type_options: editTarget.enable_x_content_type_options,
        enable_x_frame_options: editTarget.enable_x_frame_options,
        enable_referrer_policy: editTarget.enable_referrer_policy,
      }

      if (editTarget.ssl_enabled && editSslMode === 'issue' && !editTarget.cert_path) {
        setEditMessage(t('customPages.issuingCert'))
        await issueCert(editTarget.domain)
        const result = await waitForCert(editTarget.domain)
        if (result === 'success') {
          req.ssl_enabled = true
        } else {
          toast.error(t('customPages.certIssueFailed'))
          setEditSubmitting(false)
          setEditMessage('')
          return
        }
      } else if (editTarget.ssl_enabled && editSslMode === 'dns-01' && !editTarget.cert_path) {
        setEditMessage(t('customPages.issuingCert'))
        await issueCertDns(editTarget.domain, editSelectedDnsProviderId)
        const result = await waitForCert(editTarget.domain)
        if (result === 'success') {
          req.ssl_enabled = true
        } else {
          toast.error(t('customPages.certIssueFailed'))
          setEditSubmitting(false)
          setEditMessage('')
          return
        }
      } else if (editTarget.ssl_enabled && editSslMode === 'existing' && editSelectedCertDomain) {
        const cert = certs.find(c => c.domain === editSelectedCertDomain)
        if (!cert || !cert.key_path) {
          toast.error(t('customPages.certNoKey'))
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
      fetchPages()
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
      fetchPages()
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
      fetchPages()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  function contentPreview(r: RouteEntry) {
    if (r.custom_content_type === 'file') {
      return `📄 ${r.custom_content || ''}`
    }
    const text = (r.custom_content || '').replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim()
    return text.length > 80 ? text.slice(0, 80) + '...' : text
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-sm font-medium">{t('customPages.title')}</h1>
        <div className="flex gap-2">
          <button onClick={() => setOpen(true)}
            className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90">
            {t('customPages.addPage')}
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
            <th className="pb-2 px-2 pl-6 font-medium">{t('customPages.domain')}</th>
            <th className="pb-2 px-2 font-medium">{t('customPages.contentSource')}</th>
            <th className="pb-2 px-2 font-medium">{t('customPages.customHeaders')}</th>
            <th className="pb-2 px-2 font-medium">SSL</th>
            <th className="pb-2 px-2 font-medium">{t('customPages.status')}</th>
            <th className="pb-2 px-2"></th>
          </tr>
        </thead>
        <tbody>
          {pages.map(r => (
            <tr key={r.domain} className="border-b last:border-0">
              <td className="py-3 px-2 font-medium">
                <div className="flex items-center gap-2">
                  <StatusDot active={r.enabled} />
                  {r.domain}
                </div>
              </td>
              <td className="py-3 px-2 text-muted-foreground text-xs max-w-[300px] truncate">
                <span className={`inline-block px-1.5 py-0.5 rounded text-[10px] mr-1 whitespace-nowrap ${r.custom_content_type === 'file' ? 'bg-orange-100 text-orange-700' : 'bg-blue-100 text-blue-700'}`}>
                  {r.custom_content_type === 'file' ? t('customPages.file') : t('customPages.html')}
                </span>
                {contentPreview(r)}
              </td>
              <td className="py-3 px-2 text-xs text-muted-foreground">
                {r.custom_headers ? (
                  <span className="px-2 py-0.5 rounded-full bg-purple-100 text-purple-700 whitespace-nowrap">{t('customPages.configured')}</span>
                ) : (
                  <span className="text-muted-foreground/50">-</span>
                )}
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
                {r.custom_content_type !== 'file' && (
                  <button onClick={() => setPreviewContent(r.custom_content || '')}
                    className="text-xs text-muted-foreground hover:underline">{t('customPages.preview')}</button>
                )}
                <button onClick={() => handleToggle(r)} className="text-xs text-muted-foreground hover:underline">
                  {r.enabled ? t('hosts.disable') : t('hosts.enable')}
                </button>
                <button onClick={() => openEdit(r)} className="text-xs text-muted-foreground hover:underline">{t('common.edit')}</button>
                <button onClick={() => handleExportRoute(r)} className="text-xs text-muted-foreground hover:underline">{t('common.exportRoute')}</button>
                <button onClick={() => setDeleteTarget(r.domain)} className="text-xs text-destructive hover:underline">{t('common.delete')}</button>
              </td>
            </tr>
          ))}
          {pages.length === 0 && (
            <tr><td colSpan={6} className="py-8 text-center text-muted-foreground">{t('customPages.noRules')}</td></tr>
          )}
        </tbody>
      </table>
      </div>

      {open && (
        <TabbedFormDialog
          title={t('customPages.addPageTitle')}
          submitting={addSubmitting}
          message={addMessage}
          onSubmit={handleAdd}
          onCancel={() => { setOpen(false); resetAddForm() }}
          tabs={[
            {
              key: 'basic',
              label: t('customPages.basic'),
              content: (
                <div>
                  <label className="text-sm font-medium">{t('customPages.domain')}</label>
                  <input value={domain} onChange={e => setDomain(e.target.value)}
                    placeholder="maintenance.example.com" disabled={addSubmitting}
                    className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                </div>
              ),
            },
            {
              key: 'content',
              label: t('customPages.content'),
              content: (
                <>
                  <div>
                    <label className="text-sm font-medium">{t('customPages.contentSourceLabel')}</label>
                    <div className="mt-1 flex gap-4">
                      <label className="flex items-center gap-1.5 text-sm cursor-pointer">
                        <input type="radio" checked={contentType === 'inline'} onChange={() => { setContentType('inline'); setCustomContent(defaultHtml(t)) }} disabled={addSubmitting} />
                        {t('customPages.customHtml')}
                      </label>
                      <label className="flex items-center gap-1.5 text-sm cursor-pointer">
                        <input type="radio" checked={contentType === 'file'} onChange={() => { setContentType('file'); setCustomContent('') }} disabled={addSubmitting} />
                        {t('customPages.localFile')}
                      </label>
                    </div>
                  </div>
                  {contentType === 'inline' ? (
                    <div>
                      <label className="text-sm font-medium">{t('customPages.pageContent')} <span className="text-destructive">*</span></label>
                      <textarea value={customContent} onChange={e => setCustomContent(e.target.value)}
                        rows={12} disabled={addSubmitting}
                        className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono disabled:opacity-50 resize-y" />
                    </div>
                  ) : (
                    <div>
                      <label className="text-sm font-medium">{t('customPages.fileAbsolutePath')} <span className="text-destructive">*</span></label>
                      <input value={customContent} onChange={e => setCustomContent(e.target.value)}
                        placeholder="/var/www/maintenance.html" disabled={addSubmitting}
                        className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono disabled:opacity-50" />
                      <p className="text-xs text-muted-foreground mt-1">
                        {t('customPages.contentTypeHint')}
                      </p>
                    </div>
                  )}
                  <div>
                    <label className="text-sm font-medium">{t('customPages.customHeadersLabel')}</label>
                    <textarea value={customHeaders} onChange={e => setCustomHeaders(e.target.value)}
                      rows={3} disabled={addSubmitting}
                      placeholder='{"X-Custom":["value"],"Cache-Control":["no-cache"]}'
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono disabled:opacity-50 resize-y" />
                    <p className="text-xs text-muted-foreground mt-1">{t('customPages.headersHint')}</p>
                  </div>
                </>
              ),
            },
            {
              key: 'security',
              label: t('customPages.security'),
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
          title={t('customPages.editTitle', { domain: editTarget.domain })}
          submitting={editSubmitting}
          message={editMessage}
          submitLabel={t('customPages.save')}
          submittingLabel={t('customPages.processing')}
          onSubmit={handleEdit}
          onCancel={() => setEditTarget(null)}
          tabs={[
            {
              key: 'content',
              label: t('customPages.content'),
              content: (
                <>
                  <div>
                    <label className="text-sm font-medium">{t('customPages.contentSourceLabel')}</label>
                    <div className="mt-1 flex gap-4">
                      <label className="flex items-center gap-1.5 text-sm cursor-pointer">
                        <input type="radio" checked={editContentType === 'inline'} onChange={() => { setEditContentType('inline'); setEditCustomContent(defaultHtml(t)) }} disabled={editSubmitting} />
                        {t('customPages.customHtml')}
                      </label>
                      <label className="flex items-center gap-1.5 text-sm cursor-pointer">
                        <input type="radio" checked={editContentType === 'file'} onChange={() => { setEditContentType('file'); setEditCustomContent('') }} disabled={editSubmitting} />
                        {t('customPages.localFile')}
                      </label>
                    </div>
                  </div>
                  {editContentType === 'inline' ? (
                    <div>
                      <label className="text-sm font-medium">{t('customPages.pageContent')} <span className="text-destructive">*</span></label>
                      <textarea value={editCustomContent} onChange={e => setEditCustomContent(e.target.value)}
                        rows={12} disabled={editSubmitting}
                        className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono disabled:opacity-50 resize-y" />
                    </div>
                  ) : (
                    <div>
                      <label className="text-sm font-medium">{t('customPages.fileAbsolutePath')} <span className="text-destructive">*</span></label>
                      <input value={editCustomContent} onChange={e => setEditCustomContent(e.target.value)}
                        placeholder="/var/www/maintenance.html" disabled={editSubmitting}
                        className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono disabled:opacity-50" />
                      <p className="text-xs text-muted-foreground mt-1">
                        {t('customPages.contentTypeHint')}
                      </p>
                    </div>
                  )}
                  <div>
                    <label className="text-sm font-medium">{t('customPages.customHeadersLabel')}</label>
                    <textarea value={editCustomHeaders} onChange={e => setEditCustomHeaders(e.target.value)}
                      rows={3} disabled={editSubmitting}
                      placeholder='{"X-Custom":["value"]}'
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono disabled:opacity-50 resize-y" />
                  </div>
                </>
              ),
            },
            {
              key: 'security',
              label: t('customPages.security'),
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
          fetchPages()
        }}
      />

      {deleteTarget && (
        <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
          <div className="bg-background rounded-lg p-6 w-full max-w-sm space-y-4 shadow-lg">
            <h2 className="text-base font-medium">{t('customPages.confirmDelete')}</h2>
            <p className="text-sm text-muted-foreground">{t('customPages.confirmDeleteMsg', { domain: deleteTarget })}</p>
            <div className="flex items-center gap-2 justify-end">
              <button onClick={() => setDeleteTarget(null)}
                className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent">{t('common.cancel')}</button>
              <button onClick={() => handleDelete(deleteTarget)}
                className="px-3 py-1.5 text-sm rounded-md bg-destructive text-destructive-foreground hover:bg-destructive/90">{t('customPages.confirmDeleteBtn')}</button>
            </div>
          </div>
        </div>
      )}

      {previewContent !== null && (
        <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
          <div className="bg-background rounded-lg p-6 w-full max-w-2xl space-y-4 shadow-lg max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between">
              <h2 className="text-base font-medium">{t('customPages.pagePreview')}</h2>
              <button onClick={() => setPreviewContent(null)}
                className="text-sm text-muted-foreground hover:underline">{t('customPages.close')}</button>
            </div>
            <div className="border rounded-md overflow-hidden">
              <iframe
                srcDoc={previewContent}
                className="w-full h-96 bg-white"
                sandbox="allow-same-origin"
                title={t('customPages.pagePreview')}
              />
            </div>
          </div>
        </div>
      )}

      <AcmeEmailDialog />
    </div>
  )
}
