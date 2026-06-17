import { useEffect, useState, useCallback } from 'react'
import { toast } from 'sonner'
import { getAudit, cleanupAudit } from '@/lib/api'
import type { AuditEntry } from '@/lib/api'
import { useI18n } from '@/i18n'

export const ACTION_LABEL_KEYS: Record<string, string> = {
  login_success: 'audit.loginSuccess',
  login_failure: 'audit.loginFailure',
  password_change: 'audit.passwordChange',
  route_create: 'audit.routeCreate',
  route_update: 'audit.routeUpdate',
  route_delete: 'audit.routeDelete',
  cert_upload: 'audit.certUpload',
  cert_upload_file: 'audit.certUploadFile',
  cert_delete: 'audit.certDelete',
  cert_issue: 'audit.certIssue',
  cert_renew: 'audit.certRenew',
  cert_update: 'audit.certUpdate',
  cert_download: 'audit.certDownload',
  cert_revoke: 'audit.certRevoke',
  stream_create: 'audit.streamCreate',
  stream_update: 'audit.streamUpdate',
  stream_pause: 'audit.streamPause',
  stream_resume: 'audit.streamResume',
  stream_delete: 'audit.streamDelete',
  settings_update: 'audit.settingsUpdate',
  system_reload: 'audit.systemReload',
  config_import: 'audit.configImport',
  config_export: 'audit.configExport',
  access_rule_create: 'audit.accessRuleCreate',
  access_rule_update: 'audit.accessRuleUpdate',
  access_rule_delete: 'audit.accessRuleDelete',
  basic_auth_create: 'audit.basicAuthCreate',
  basic_auth_update: 'audit.basicAuthUpdate',
  basic_auth_delete: 'audit.basicAuthDelete',
  rate_limit_create: 'audit.rateLimitCreate',
  rate_limit_update: 'audit.rateLimitUpdate',
  rate_limit_delete: 'audit.rateLimitDelete',
  rule_group_create: 'audit.ruleGroupCreate',
  rule_group_update: 'audit.ruleGroupUpdate',
  rule_group_delete: 'audit.ruleGroupDelete',
  rule_group_bind: 'audit.ruleGroupBind',
  route_acl_bind: 'audit.routeAclBind',
  route_acl_unbind: 'audit.routeAclUnbind',
  route_acl_set: 'audit.routeAclSet',
  geoip_db_upload: 'audit.geoipDbUpload',
  geoip_db_download: 'audit.geoipDbDownload',
  geoip_rule_update: 'audit.geoipRuleUpdate',
  geoip_rule_import: 'audit.geoipRuleImport',
  geoip_rule_delete: 'audit.geoipRuleDelete',
  geoip_maxmind_key_save: 'audit.geoipMaxmindKeySave',
  dns_provider_create: 'audit.dnsProviderCreate',
  dns_provider_update: 'audit.dnsProviderUpdate',
  dns_provider_delete: 'audit.dnsProviderDelete',
  ddns_task_create: 'audit.ddnsCreate',
  ddns_task_update: 'audit.ddnsUpdate',
  ddns_task_delete: 'audit.ddnsDelete',
  ddns_task_trigger: 'audit.ddnsTrigger',
  ddns_update: 'audit.ddnsAutoUpdate',
}

export const ACTION_COLORS: Record<string, string> = {
  // 绿色：创建/新增
  login_success: 'bg-green-100 text-green-700',
  route_create: 'bg-green-100 text-green-700',
  cert_upload: 'bg-green-100 text-green-700',
  cert_upload_file: 'bg-green-100 text-green-700',
  stream_create: 'bg-green-100 text-green-700',
  access_rule_create: 'bg-green-100 text-green-700',
  basic_auth_create: 'bg-green-100 text-green-700',
  rate_limit_create: 'bg-green-100 text-green-700',
  rule_group_create: 'bg-green-100 text-green-700',
  geoip_db_upload: 'bg-green-100 text-green-700',
  geoip_rule_import: 'bg-green-100 text-green-700',
  dns_provider_create: 'bg-green-100 text-green-700',
  ddns_task_create: 'bg-green-100 text-green-700',
  config_import: 'bg-green-100 text-green-700',
  // 红色：删除/失败
  login_failure: 'bg-red-100 text-red-700',
  route_delete: 'bg-red-100 text-red-700',
  cert_delete: 'bg-red-100 text-red-700',
  stream_delete: 'bg-red-100 text-red-700',
  access_rule_delete: 'bg-red-100 text-red-700',
  basic_auth_delete: 'bg-red-100 text-red-700',
  rate_limit_delete: 'bg-red-100 text-red-700',
  rule_group_delete: 'bg-red-100 text-red-700',
  geoip_rule_delete: 'bg-red-100 text-red-700',
  dns_provider_delete: 'bg-red-100 text-red-700',
  ddns_task_delete: 'bg-red-100 text-red-700',
  // 黄色：修改/更新
  password_change: 'bg-yellow-100 text-yellow-700',
  route_update: 'bg-yellow-100 text-yellow-700',
  cert_update: 'bg-yellow-100 text-yellow-700',
  settings_update: 'bg-yellow-100 text-yellow-700',
  stream_update: 'bg-yellow-100 text-yellow-700',
  access_rule_update: 'bg-yellow-100 text-yellow-700',
  basic_auth_update: 'bg-yellow-100 text-yellow-700',
  rate_limit_update: 'bg-yellow-100 text-yellow-700',
  rule_group_update: 'bg-yellow-100 text-yellow-700',
  route_acl_set: 'bg-yellow-100 text-yellow-700',
  geoip_rule_update: 'bg-yellow-100 text-yellow-700',
  geoip_maxmind_key_save: 'bg-yellow-100 text-yellow-700',
  dns_provider_update: 'bg-yellow-100 text-yellow-700',
  ddns_task_update: 'bg-yellow-100 text-yellow-700',
  // 蓝色：操作/执行
  cert_issue: 'bg-blue-100 text-blue-700',
  cert_renew: 'bg-blue-100 text-blue-700',
  cert_download: 'bg-blue-100 text-blue-700',
  cert_revoke: 'bg-orange-100 text-orange-700',
  system_reload: 'bg-blue-100 text-blue-700',
  config_export: 'bg-blue-100 text-blue-700',
  stream_pause: 'bg-blue-100 text-blue-700',
  stream_resume: 'bg-blue-100 text-blue-700',
  rule_group_bind: 'bg-blue-100 text-blue-700',
  route_acl_bind: 'bg-blue-100 text-blue-700',
  geoip_db_download: 'bg-blue-100 text-blue-700',
  ddns_task_trigger: 'bg-blue-100 text-blue-700',
  ddns_update: 'bg-blue-100 text-blue-700',
  // 橙色：解除/断开
  route_acl_unbind: 'bg-orange-100 text-orange-700',
}

const PAGE_SIZES = [20, 50, 100]

interface AuditLogPageProps {
  category: string
  title: string
}

export function AuditLogPage({ category, title }: AuditLogPageProps) {
  const { t } = useI18n()
  const [entries, setEntries] = useState<AuditEntry[]>([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [loading, setLoading] = useState(false)
  const [loadError, setLoadError] = useState('')

  const [cleanupOpen, setCleanupOpen] = useState(false)
  const [cleanupDays, setCleanupDays] = useState(90)
  const [cleanupSubmitting, setCleanupSubmitting] = useState(false)

  const totalPages = Math.max(1, Math.ceil(total / pageSize))

  const fetchAudit = useCallback(async () => {
    setLoading(true)
    setLoadError('')
    try {
      const data = await getAudit({ category, page, page_size: pageSize })
      setEntries(data.items || [])
      setTotal(data.total)
    } catch (err: any) {
      setLoadError(err.message)
    }
    setLoading(false)
  }, [category, page, pageSize])

  useEffect(() => {
    setPage(1)
  }, [category])

  useEffect(() => {
    fetchAudit()
  }, [fetchAudit])

  function handlePageSizeChange(size: number) {
    setPageSize(size)
    setPage(1)
  }

  async function handleCleanup() {
    if (cleanupDays < 1) { toast.error(t('audit.cleanupMinDays')); return }
    setCleanupSubmitting(true)
    try {
      const res = await cleanupAudit(cleanupDays, category)
      toast.success(t('audit.cleanupComplete', { count: res.deleted }))
      setCleanupOpen(false)
      setPage(1)
      fetchAudit()
    } catch (err: any) {
      toast.error(err.message)
    }
    setCleanupSubmitting(false)
  }

  function formatDetail(detail: string) {
    try {
      const obj = JSON.parse(detail)
      return Object.entries(obj).map(([k, v]) => `${k}: ${v}`).join(', ')
    } catch {
      return detail
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-medium">{title}</h1>
        <button onClick={() => setCleanupOpen(true)}
          className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent">
          {t('audit.cleanupLogs')}
        </button>
      </div>

      {loadError && (
        <div className="border border-destructive/50 rounded-lg p-4 text-sm text-destructive">
          {loadError}
        </div>
      )}

      {loading && (
        <div className="text-sm text-muted-foreground py-4 text-center">{t('audit.loading')}</div>
      )}

      {!loading && (
        <>
          <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b text-muted-foreground text-left">
                <th className="pb-2 px-2 font-medium">{t('audit.time')}</th>
                <th className="pb-2 px-2 font-medium">{t('audit.action')}</th>
                <th className="pb-2 px-2 font-medium">{t('audit.target')}</th>
                <th className="pb-2 px-2 font-medium">{t('audit.detail')}</th>
                <th className="pb-2 px-2 font-medium">IP</th>
              </tr>
            </thead>
            <tbody>
              {entries.map(e => (
                <tr key={e.id} className="border-b last:border-0">
                  <td className="py-3 px-2 text-xs text-muted-foreground whitespace-nowrap">{e.created_at}</td>
                  <td className="py-3 px-2">
                    <span className={`text-xs px-2 py-0.5 rounded-full whitespace-nowrap ${ACTION_COLORS[e.action] || 'bg-gray-100 text-gray-600'}`}>
                      {ACTION_LABEL_KEYS[e.action] ? t(ACTION_LABEL_KEYS[e.action]) : e.action}
                    </span>
                  </td>
                  <td className="py-3 px-2 font-mono text-xs max-w-[200px] truncate">{e.target || '-'}</td>
                  <td className="py-3 px-2 text-xs text-muted-foreground max-w-[300px] truncate">{formatDetail(e.detail)}</td>
                  <td className="py-3 px-2 text-xs whitespace-nowrap">
                    {(!e.ip || e.ip === 'system') ? (
                      <span className="px-2 py-0.5 rounded-full bg-gray-100 text-gray-500 whitespace-nowrap">{t('audit.system')}</span>
                    ) : (
                      <span className="font-mono text-muted-foreground">{e.ip}</span>
                    )}
                  </td>
                </tr>
              ))}
              {entries.length === 0 && (
                <tr><td colSpan={5} className="py-8 text-center text-muted-foreground">{t('audit.noLogs')}</td></tr>
              )}
            </tbody>
          </table>
          </div>

          {total > 0 && (
            <div className="flex items-center justify-between text-sm">
              <div className="text-muted-foreground">
                {t('audit.total', { count: total })}
                <select value={pageSize} onChange={e => handlePageSizeChange(Number(e.target.value))}
                  className="ml-2 px-2 py-1 text-sm border rounded-md bg-background outline-none">
                  {PAGE_SIZES.map(s => (
                    <option key={s} value={s}>{t('audit.perPage', { size: s })}</option>
                  ))}
                </select>
              </div>
              <div className="flex items-center gap-2">
                <button onClick={() => setPage(p => Math.max(1, p - 1))} disabled={page <= 1}
                  className="px-3 py-1 rounded-md border hover:bg-accent disabled:opacity-50 disabled:cursor-not-allowed">
                  {t('audit.prevPage')}
                </button>
                <span className="text-muted-foreground">{page} / {totalPages}</span>
                <button onClick={() => setPage(p => Math.min(totalPages, p + 1))} disabled={page >= totalPages}
                  className="px-3 py-1 rounded-md border hover:bg-accent disabled:opacity-50 disabled:cursor-not-allowed">
                  {t('audit.nextPage')}
                </button>
              </div>
            </div>
          )}
        </>
      )}

      {cleanupOpen && (
        <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
          <div className="bg-background rounded-lg p-6 w-full max-w-sm space-y-4 shadow-lg">
            <h2 className="text-base font-medium">{t('audit.cleanupTitle')}</h2>
            <div>
              <label className="text-xs text-muted-foreground">{t('audit.retainDays')}</label>
              <input type="number" value={cleanupDays} onChange={e => setCleanupDays(Number(e.target.value))}
                min={1} disabled={cleanupSubmitting}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
            </div>
            <p className="text-xs text-destructive">
              {t('audit.cleanupWarning', { days: cleanupDays })}
            </p>
            <div className="flex gap-2 justify-end">
              <button onClick={() => setCleanupOpen(false)}
                className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent">{t('form.cancel')}</button>
              <button onClick={handleCleanup} disabled={cleanupSubmitting}
                className="px-3 py-1.5 text-sm rounded-md bg-destructive text-destructive-foreground hover:bg-destructive/90 disabled:opacity-50">
                {cleanupSubmitting ? t('audit.cleaning') : t('audit.confirmCleanup')}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
