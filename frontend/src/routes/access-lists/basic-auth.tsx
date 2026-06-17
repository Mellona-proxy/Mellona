import { createFileRoute } from '@tanstack/react-router'
import { useEffect, useState, useCallback } from 'react'
import { getBasicAuth, addBasicAuth, updateBasicAuth, deleteBasicAuth } from '@/lib/api'
import type { BasicAuthRule } from '@/lib/api'
import { useI18n } from '@/i18n'
import { StatusDot } from '@/components/status-dot'
import { toast } from 'sonner'

export const Route = createFileRoute('/access-lists/basic-auth')({
  component: BasicAuthPage,
})

function BasicAuthPage() {
  const { t } = useI18n()
  const [rules, setRules] = useState<BasicAuthRule[]>([])
  const [loading, setLoading] = useState(false)
  const [loadError, setLoadError] = useState('')

  const [dialogOpen, setDialogOpen] = useState(false)
  const [editId, setEditId] = useState<number | null>(null)
  const [formName, setFormName] = useState('')
  const [formUsername, setFormUsername] = useState('')
  const [formPassword, setFormPassword] = useState('')
  const [formEnabled, setFormEnabled] = useState(true)
  const [submitting, setSubmitting] = useState(false)

  const fetchRules = useCallback(async () => {
    setLoading(true)
    setLoadError('')
    try {
      const data = await getBasicAuth()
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
    setFormUsername('')
    setFormPassword('')
    setFormEnabled(true)
    setDialogOpen(true)
  }

  function openEdit(rule: BasicAuthRule) {
    setEditId(rule.id)
    setFormName(rule.name)
    setFormUsername(rule.username)
    setFormPassword('')
    setFormEnabled(rule.enabled)
    setDialogOpen(true)
  }

  async function handleSubmit() {
    if (!formName.trim()) { toast.error(t('common.ruleNameRequired')); return }
    if (!formUsername.trim()) { toast.error(t('basicAuth.usernameRequired')); return }
    if (!editId && formPassword.length < 4) { toast.error(t('basicAuth.passwordMinLengthError')); return }
    if (editId && formPassword && formPassword.length < 4) { toast.error(t('basicAuth.passwordMinLengthError')); return }
    setSubmitting(true)
    try {
      if (editId) {
        const body: { name?: string; username?: string; password?: string; enabled?: boolean } = {
          name: formName,
          username: formUsername,
          enabled: formEnabled,
        }
        if (formPassword) body.password = formPassword
        await updateBasicAuth(editId, body)
      } else {
        await addBasicAuth({
          name: formName,
          username: formUsername,
          password: formPassword,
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
    if (!confirm(t('basicAuth.confirmDelete'))) return
    try {
      await deleteBasicAuth(id)
      fetchRules()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  async function handleToggle(rule: BasicAuthRule) {
    try {
      await updateBasicAuth(rule.id, { enabled: !rule.enabled })
      fetchRules()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  return (
    <div className="space-y-4">
      <div>
        <div className="flex items-center justify-between">
          <h1 className="text-sm font-medium">{t('accessLists.basicAuth.title')}</h1>
          <button onClick={openAdd}
            className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90">
            {t('common.addRule')}
          </button>
        </div>
        <p className="text-sm text-muted-foreground mt-1.5">
          {t('basicAuth.description')}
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
                <th className="pb-2 px-2 font-medium">{t('basicAuth.username')}</th>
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
                  <td className="py-3 px-2 font-mono text-xs">{r.username}</td>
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
                <tr><td colSpan={4} className="py-8 text-center text-muted-foreground">{t('common.noRules')}</td></tr>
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
                placeholder={t('basicAuth.namePlaceholder')}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
            </div>

            <div>
              <label className="text-sm font-medium">{t('basicAuth.username')}</label>
              <input value={formUsername} onChange={e => setFormUsername(e.target.value)}
                placeholder="admin"
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
            </div>

            <div>
              <label className="text-sm font-medium">{editId ? t('basicAuth.newPassword') : t('basicAuth.password')}</label>
              <input type="password" value={formPassword} onChange={e => setFormPassword(e.target.value)}
                placeholder={editId ? t('basicAuth.keepPassword') : t('basicAuth.passwordMinLength')}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
            </div>

            <div className="flex items-center gap-2">
              <input type="checkbox" id="ba-enabled" checked={formEnabled}
                onChange={e => setFormEnabled(e.target.checked)}
                className="rounded" />
              <label htmlFor="ba-enabled" className="text-sm">{t('common.enabled')}</label>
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
