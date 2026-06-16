import { createFileRoute } from '@tanstack/react-router'
import { useEffect, useState, useCallback } from 'react'
import { getAccessRules, addAccessRule, updateAccessRule, deleteAccessRule } from '@/lib/api'
import type { AccessRule } from '@/lib/api'
import { useI18n } from '@/i18n'
import { StatusDot } from '@/components/status-dot'
import { toast } from 'sonner'

export const Route = createFileRoute('/access-lists/ip-access')({
  component: IpAccessPage,
})

function IpAccessPage() {
  const { t } = useI18n()
  const [rules, setRules] = useState<AccessRule[]>([])
  const [loading, setLoading] = useState(false)
  const [loadError, setLoadError] = useState('')

  const [dialogOpen, setDialogOpen] = useState(false)
  const [editId, setEditId] = useState<number | null>(null)
  const [formName, setFormName] = useState('')
  const [formRuleType, setFormRuleType] = useState<'whitelist' | 'blacklist'>('whitelist')
  const [formCidr, setFormCidr] = useState('')
  const [formDesc, setFormDesc] = useState('')
  const [formEnabled, setFormEnabled] = useState(true)
  const [submitting, setSubmitting] = useState(false)

  const fetchRules = useCallback(async () => {
    setLoading(true)
    setLoadError('')
    try {
      const data = await getAccessRules('manual')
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
    setFormRuleType('whitelist')
    setFormCidr('')
    setFormDesc('')
    setFormEnabled(true)
    setDialogOpen(true)
  }

  function openEdit(rule: AccessRule) {
    setEditId(rule.id)
    setFormName(rule.name)
    setFormRuleType(rule.rule_type)
    setFormCidr(rule.cidr)
    setFormDesc(rule.description)
    setFormEnabled(rule.enabled)
    setDialogOpen(true)
  }

  async function handleSubmit() {
    if (!formName.trim()) { toast.error(t('common.ruleNameRequired')); return }
    if (!formCidr.trim()) { toast.error(t('ipAccess.cidrRequired')); return }
    setSubmitting(true)
    try {
      if (editId) {
        await updateAccessRule(editId, {
          name: formName,
          rule_type: formRuleType,
          cidr: formCidr,
          description: formDesc,
          enabled: formEnabled,
        })
      } else {
        await addAccessRule({
          name: formName,
          rule_type: formRuleType,
          source: 'manual',
          cidr: formCidr,
          description: formDesc,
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
    if (!confirm(t('ipAccess.confirmDelete'))) return
    try {
      await deleteAccessRule(id)
      fetchRules()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  async function handleToggle(rule: AccessRule) {
    try {
      await updateAccessRule(rule.id, { enabled: !rule.enabled })
      fetchRules()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  return (
    <div className="space-y-4">
      <div>
        <div className="flex items-center justify-between">
          <h1 className="text-sm font-medium">{t('accessLists.ipAccess.title')}</h1>
          <button onClick={openAdd}
            className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90">
            {t('common.addRule')}
          </button>
        </div>
        <p className="text-sm text-muted-foreground mt-1.5">
          {t('ipAccess.description')}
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
                <th className="pb-2 px-2 font-medium">{t('common.type')}</th>
                <th className="pb-2 px-2 font-medium">{t('ipAccess.cidr')}</th>
                <th className="pb-2 px-2 font-medium">{t('common.description')}</th>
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
                      r.rule_type === 'whitelist'
                        ? 'bg-emerald-100 text-emerald-700'
                        : 'bg-red-100 text-red-700'
                    }`}>
                      {r.rule_type === 'whitelist' ? t('common.whitelist') : t('common.blacklist')}
                    </span>
                  </td>
                  <td className="py-3 px-2 font-mono text-xs">{r.cidr}</td>
                  <td className="py-3 px-2 text-xs text-muted-foreground max-w-[200px] truncate">
                    {r.description || '-'}
                  </td>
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

      {dialogOpen && (
        <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
          <div className="bg-background rounded-lg p-6 w-full max-w-md space-y-4 shadow-lg">
            <h2 className="text-base font-medium">{editId ? t('common.editRule') : t('common.addRule')}</h2>

            <div>
              <label className="text-sm font-medium">{t('common.ruleName')}</label>
              <input value={formName} onChange={e => setFormName(e.target.value)}
                placeholder={t('ipAccess.namePlaceholder')}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
            </div>

            <div>
              <label className="text-sm font-medium">{t('common.ruleType')}</label>
              <select value={formRuleType} onChange={e => setFormRuleType(e.target.value as any)}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
                <option value="whitelist">{t('common.whitelist')}</option>
                <option value="blacklist">{t('common.blacklist')}</option>
              </select>
            </div>

            <div>
              <label className="text-sm font-medium">{t('ipAccess.cidrLabel')}</label>
              <input value={formCidr} onChange={e => setFormCidr(e.target.value)}
                placeholder={t('ipAccess.cidrPlaceholder')}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono" />
              <p className="text-xs text-muted-foreground mt-1">{t('ipAccess.cidrHint')}</p>
            </div>

            <div>
              <label className="text-sm font-medium">{t('common.description')}</label>
              <input value={formDesc} onChange={e => setFormDesc(e.target.value)}
                placeholder={t('common.optional')}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
            </div>

            <div className="flex items-center gap-2">
              <input type="checkbox" id="acl-enabled" checked={formEnabled}
                onChange={e => setFormEnabled(e.target.checked)}
                className="rounded" />
              <label htmlFor="acl-enabled" className="text-sm">{t('common.enabled')}</label>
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
