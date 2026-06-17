import { createFileRoute } from '@tanstack/react-router'
import { useEffect, useState, useCallback } from 'react'
import { getRateLimits, addRateLimit, updateRateLimit, deleteRateLimit } from '@/lib/api'
import type { RateLimitRule } from '@/lib/api'
import { useI18n } from '@/i18n'
import { StatusDot } from '@/components/status-dot'
import { toast } from 'sonner'

export const Route = createFileRoute('/access-lists/rate-limit')({
  component: RateLimitPage,
})

function RateLimitPage() {
  const { t } = useI18n()
  const [rules, setRules] = useState<RateLimitRule[]>([])
  const [loading, setLoading] = useState(false)
  const [loadError, setLoadError] = useState('')

  const [dialogOpen, setDialogOpen] = useState(false)
  const [editId, setEditId] = useState<number | null>(null)
  const [formName, setFormName] = useState('')
  const [formScope, setFormScope] = useState<'ip' | 'domain'>('ip')
  const [formRpm, setFormRpm] = useState(60)
  const [formBurst, setFormBurst] = useState(10)
  const [formEnabled, setFormEnabled] = useState(true)
  const [submitting, setSubmitting] = useState(false)

  const fetchRules = useCallback(async () => {
    setLoading(true)
    setLoadError('')
    try {
      const data = await getRateLimits()
      setRules(data.rules || [])
    } catch (err: any) {
      setLoadError(err.message)
    }
    setLoading(false)
  }, [])

  useEffect(() => { fetchRules() }, [fetchRules])

  function openAdd() {
    setEditId(null)
    setFormName('')
    setFormScope('ip')
    setFormRpm(60)
    setFormBurst(10)
    setFormEnabled(true)
    setDialogOpen(true)
  }

  function openEdit(rule: RateLimitRule) {
    setEditId(rule.id)
    setFormName(rule.name)
    setFormScope(rule.scope)
    setFormRpm(rule.requests_per_minute)
    setFormBurst(rule.burst)
    setFormEnabled(rule.enabled)
    setDialogOpen(true)
  }

  async function handleSubmit() {
    if (!formName.trim()) { toast.error(t('common.ruleNameRequired')); return }
    if (formRpm <= 0) { toast.error(t('rateLimit.rpmRequired')); return }
    if (formBurst <= 0) { toast.error(t('rateLimit.burstRequired')); return }
    setSubmitting(true)
    try {
      if (editId) {
        await updateRateLimit(editId, {
          name: formName,
          scope: formScope,
          requests_per_minute: formRpm,
          burst: formBurst,
          enabled: formEnabled,
        })
      } else {
        await addRateLimit({
          name: formName,
          scope: formScope,
          requests_per_minute: formRpm,
          burst: formBurst,
          enabled: formEnabled,
        })
      }
      setDialogOpen(false)
      fetchRules()
    } catch (err: any) {
      toast.error(err.message)
    }
    setSubmitting(false)
  }

  async function handleDelete(id: number) {
    if (!confirm(t('rateLimit.confirmDelete'))) return
    try {
      await deleteRateLimit(id)
      fetchRules()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  async function handleToggle(rule: RateLimitRule) {
    try {
      await updateRateLimit(rule.id, { enabled: !rule.enabled })
      fetchRules()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  return (
    <div className="space-y-4">
      <div>
        <div className="flex items-center justify-between">
          <h1 className="text-sm font-medium">{t('accessLists.rateLimit.title')}</h1>
          <button onClick={openAdd}
            className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90">
            {t('common.addRule')}
          </button>
        </div>
        <p className="text-sm text-muted-foreground mt-1.5">
          {t('rateLimit.description')}
        </p>
      </div>

      {loadError && (
        <div className="border border-destructive/50 rounded-lg p-4 text-sm text-destructive">{loadError}</div>
      )}

      {loading && <div className="text-sm text-muted-foreground py-4 text-center">{t('common.loading')}</div>}

      {!loading && (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b text-muted-foreground text-left">
                <th className="pb-2 px-2 pl-6 font-medium">{t('common.name')}</th>
                <th className="pb-2 px-2 font-medium">{t('rateLimit.dimension')}</th>
                <th className="pb-2 px-2 font-medium">{t('rateLimit.rpm')}</th>
                <th className="pb-2 px-2 font-medium">{t('rateLimit.burst')}</th>
                <th className="pb-2 px-2 font-medium">{t('common.enabled')}</th>
                <th className="pb-2 px-2 font-medium">{t('common.action')}</th>
              </tr>
            </thead>
            <tbody>
              {rules.map(r => (
                <tr key={r.id} className="border-b last:border-0">
                  <td className="py-3 px-2 font-medium">
                    <div className="flex items-center gap-2">
                      <StatusDot active={(r.binding_count ?? 0) > 0} />
                      {r.name}
                    </div>
                  </td>
                  <td className="py-3 px-2">
                    <span className={`text-xs px-2 py-0.5 rounded-full whitespace-nowrap ${
                      r.scope === 'ip'
                        ? 'bg-blue-100 text-blue-700'
                        : 'bg-purple-100 text-purple-700'
                    }`}>
                      {r.scope === 'ip' ? t('rateLimit.byIp') : t('rateLimit.byDomain')}
                    </span>
                  </td>
                  <td className="py-3 px-2 font-mono text-xs">{r.requests_per_minute}</td>
                  <td className="py-3 px-2 font-mono text-xs">{r.burst}</td>
                  <td className="py-3 px-2">
                    <button onClick={() => handleToggle(r)}
                      className={`text-xs px-2 py-0.5 rounded-full cursor-pointer ${
                        r.enabled
                          ? 'bg-emerald-100 text-emerald-700'
                          : 'bg-gray-100 text-gray-500'
                      }`}>
                      {r.enabled ? t('common.enabled') : t('common.disabled')}
                    </button>
                  </td>
                  <td className="py-3 px-2">
                    <div className="flex items-center gap-2">
                      <button onClick={() => openEdit(r)}
                        className="text-xs text-muted-foreground hover:text-foreground">{t('common.edit')}</button>
                      <button onClick={() => handleDelete(r.id)}
                        className="text-xs text-destructive hover:text-destructive/80">{t('common.delete')}</button>
                    </div>
                  </td>
                </tr>
              ))}
              {rules.length === 0 && (
                <tr><td colSpan={6} className="py-8 text-center text-muted-foreground">{t('common.noRules')}</td></tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {!loading && rules.length > 0 && (
        <div className="rounded-lg border p-4 space-y-2 text-xs text-muted-foreground">
          <p className="font-medium text-foreground text-sm">{t('rateLimit.tokenBucketExplain')}</p>
          {rules.map(r => (
            <p key={r.id}>
              <span className="font-medium text-foreground">{r.name}</span>
              {' '}
              <span className={r.scope === 'ip' ? 'text-blue-600' : 'text-purple-600'}>
                [{r.scope === 'ip' ? t('ruleGroups.ipScope') : t('ruleGroups.domainScope')}]
              </span>
              {' '}{t('rateLimit.bucketDetail', { rpm: r.requests_per_minute, rps: (r.requests_per_minute / 60).toFixed(1), burst: r.burst })}
            </p>
          ))}
        </div>
      )}

      {dialogOpen && (
        <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
          <div className="bg-background rounded-lg p-6 w-full max-w-md space-y-4 shadow-lg">
            <h2 className="text-base font-medium">{editId ? t('common.editRule') : t('common.addRule')}</h2>

            <div>
              <label className="text-sm font-medium">{t('common.ruleName')}</label>
              <input value={formName} onChange={e => setFormName(e.target.value)}
                placeholder={t('rateLimit.namePlaceholder')}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
            </div>

            <div>
              <label className="text-sm font-medium">{t('rateLimit.scopeLabel')}</label>
              <select value={formScope} onChange={e => setFormScope(e.target.value as any)}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
                <option value="ip">{t('rateLimit.ipScopeOption')}</option>
                <option value="domain">{t('rateLimit.domainScopeOption')}</option>
              </select>
            </div>

            <div>
              <label className="text-sm font-medium">{t('rateLimit.rpm')}</label>
              <input type="number" value={formRpm} onChange={e => setFormRpm(Number(e.target.value))}
                min={1}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono" />
              <p className="text-xs text-muted-foreground mt-1">{t('rateLimit.rpmHint', { rps: (formRpm / 60).toFixed(1) })}</p>
            </div>

            <div>
              <label className="text-sm font-medium">{t('rateLimit.burst')}</label>
              <input type="number" value={formBurst} onChange={e => setFormBurst(Number(e.target.value))}
                min={1}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono" />
              <p className="text-xs text-muted-foreground mt-1">{t('rateLimit.burstHint')}</p>
            </div>

            <div className="flex items-center gap-2">
              <input type="checkbox" id="rl-enabled" checked={formEnabled}
                onChange={e => setFormEnabled(e.target.checked)}
                className="rounded" />
              <label htmlFor="rl-enabled" className="text-sm">{t('common.enabled')}</label>
            </div>

            <div className="flex items-center gap-2 justify-end">
              <button onClick={() => setDialogOpen(false)}
                className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent">{t('common.cancel')}</button>
              <button onClick={handleSubmit} disabled={submitting}
                className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50">
                {submitting ? t('common.submitting') : t('common.confirm')}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
