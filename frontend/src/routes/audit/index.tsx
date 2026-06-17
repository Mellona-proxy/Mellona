import { createFileRoute } from '@tanstack/react-router'
import { useEffect, useState, useCallback } from 'react'
import { getAudit, cleanupAudit } from '@/lib/api'
import type { AuditEntry } from '@/lib/api'
import { ACTION_LABEL_KEYS, ACTION_COLORS } from '@/components/audit-log-page'
import { useI18n } from '@/i18n'
import { formatTime } from '@/lib/utils'
import { toast } from 'sonner'

export const Route = createFileRoute('/audit/')({
  component: AllAuditLog,
})

const PAGE_SIZES = [20, 50, 100, 200]

function AllAuditLog() {
  const { t } = useI18n()
  const [entries, setEntries] = useState<AuditEntry[]>([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(50)
  const [loading, setLoading] = useState(false)
  const [loadError, setLoadError] = useState('')
  const [filterAction, setFilterAction] = useState('')

  const [cleanupOpen, setCleanupOpen] = useState(false)
  const [cleanupDays, setCleanupDays] = useState(90)
  const [cleanupSubmitting, setCleanupSubmitting] = useState(false)

  const totalPages = Math.max(1, Math.ceil(total / pageSize))

  const fetchAudit = useCallback(async () => {
    setLoading(true)
    setLoadError('')
    try {
      const data = await getAudit({ page, page_size: pageSize, action: filterAction || undefined })
      setEntries(data.items || [])
      setTotal(data.total)
    } catch (err: any) {
      setLoadError(err.message)
    }
    setLoading(false)
  }, [page, pageSize, filterAction])

  useEffect(() => {
    setPage(1)
  }, [filterAction, pageSize])

  useEffect(() => {
    fetchAudit()
  }, [fetchAudit])

  async function handleCleanup() {
    if (cleanupDays < 1) { toast.error(t('audit.cleanupMinDays')); return }
    setCleanupSubmitting(true)
    try {
      const res = await cleanupAudit(cleanupDays)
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
        <h1 className="text-sm font-medium">{t('auditAll.title')}</h1>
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

      <div className="flex items-center gap-3 text-sm">
        <span className="text-muted-foreground">{t('auditAll.filterAction')}</span>
        <select value={filterAction} onChange={e => setFilterAction(e.target.value)}
          className="px-2 py-1 text-sm border rounded-md bg-background outline-none">
          <option value="">{t('auditAll.all')}</option>
          {Object.entries(ACTION_LABEL_KEYS).map(([k, v]) => (
            <option key={k} value={k}>{t(v)}</option>
          ))}
        </select>
      </div>

      {loading && (
        <div className="text-sm text-muted-foreground py-4 text-center">{t('audit.loading')}</div>
      )}

      {!loading && (
        <>
          <div className="overflow-x-auto min-w-0">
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
                  <td className="py-3 px-2 text-xs text-muted-foreground whitespace-nowrap">{formatTime(e.created_at)}</td>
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
                <select value={pageSize} onChange={e => setPageSize(Number(e.target.value))}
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
              <label className="text-sm font-medium">{t('audit.retainDays')}</label>
              <input type="number" value={cleanupDays} onChange={e => setCleanupDays(Number(e.target.value))}
                min={1} disabled={cleanupSubmitting}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
            </div>
            <p className="text-xs text-destructive">
              {t('audit.cleanupWarning', { days: cleanupDays })}
            </p>
            <div className="flex items-center gap-2 justify-end">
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
