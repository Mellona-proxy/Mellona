import { createFileRoute } from '@tanstack/react-router'
import { useEffect, useState, useCallback } from 'react'
import { getDnsProviders, getDnsProviderTypes, addDnsProvider, updateDnsProvider, deleteDnsProvider } from '@/lib/api'
import type { DnsProvider, DnsProviderType } from '@/lib/api'
import { useI18n } from '@/i18n'
import { toast } from 'sonner'

export const Route = createFileRoute('/ddns/dns-providers')({
  component: DnsProvidersPage,
})

function DnsProvidersPage() {
  const { t } = useI18n()
  const [providers, setProviders] = useState<DnsProvider[]>([])
  const [providerTypes, setProviderTypes] = useState<DnsProviderType[]>([])
  const [loading, setLoading] = useState(false)
  const [loadError, setLoadError] = useState('')

  const [dialogOpen, setDialogOpen] = useState(false)
  const [editId, setEditId] = useState<number | null>(null)
  const [formName, setFormName] = useState('')
  const [formProvider, setFormProvider] = useState('')
  const [formCredentials, setFormCredentials] = useState<Record<string, string>>({})
  const [formEnabled, setFormEnabled] = useState(true)
  const [submitting, setSubmitting] = useState(false)

  const fetchProviders = useCallback(async () => {
    setLoading(true)
    setLoadError('')
    try {
      const data = await getDnsProviders()
      setProviders(data.items || [])
    } catch (err: any) {
      setLoadError(err.message)
    }
    setLoading(false)
  }, [])

  const fetchProviderTypes = useCallback(async () => {
    try {
      const data = await getDnsProviderTypes()
      setProviderTypes(data.items || [])
    } catch { /* ignore */ }
  }, [])

  useEffect(() => {
    fetchProviders()
    fetchProviderTypes()
  }, [fetchProviders, fetchProviderTypes])

  function openAdd() {
    setEditId(null)
    setFormName('')
    setFormProvider('')
    setFormCredentials({})
    setFormEnabled(true)
    setDialogOpen(true)
  }

  function openEdit(p: DnsProvider) {
    setEditId(p.id)
    setFormName(p.name)
    setFormProvider(p.provider)
    const selectedType = providerTypes.find(pt => pt.id === p.provider)
    const initCreds: Record<string, string> = {}
    if (selectedType) {
      for (const key of Object.keys(selectedType.credentials_format)) {
        initCreds[key] = ''
      }
    }
    setFormCredentials(initCreds)
    setFormEnabled(p.enabled)
    setDialogOpen(true)
  }

  function handleProviderTypeChange(typeId: string) {
    setFormProvider(typeId)
    const selectedType = providerTypes.find(pt => pt.id === typeId)
    const initCreds: Record<string, string> = {}
    if (selectedType) {
      for (const key of Object.keys(selectedType.credentials_format)) {
        initCreds[key] = ''
      }
    }
    setFormCredentials(initCreds)
  }

  function updateCredential(key: string, value: string) {
    setFormCredentials(prev => ({ ...prev, [key]: value }))
  }

  async function handleSubmit() {
    if (!formName.trim()) { toast.error(t('ddns.dnsProvider.nameRequired')); return }
    if (!formProvider) { toast.error(t('ddns.dnsProvider.typeRequired')); return }

    const selectedType = providerTypes.find(pt => pt.id === formProvider)
    if (selectedType && !editId) {
      for (const key of Object.keys(selectedType.credentials_format)) {
        if (!formCredentials[key]?.trim()) {
          toast.error(`${selectedType.credentials_format[key]} is required`)
          return
        }
      }
    }

    setSubmitting(true)
    try {
      const credJson = JSON.stringify(formCredentials)
      if (editId) {
        const updateData: any = { name: formName, enabled: formEnabled }
        const hasCredValue = Object.values(formCredentials).some(v => v.trim())
        if (hasCredValue) {
          updateData.credentials = credJson
        }
        await updateDnsProvider(editId, updateData)
      } else {
        await addDnsProvider({
          provider: formProvider,
          name: formName,
          credentials: credJson,
          enabled: formEnabled,
        })
      }
      setDialogOpen(false)
      fetchProviders()
    } catch (err: any) {
      toast.error(err.message)
    }
    setSubmitting(false)
  }

  async function handleDelete(id: number) {
    if (!confirm(t('ddns.dnsProvider.confirmDelete'))) return
    try {
      await deleteDnsProvider(id)
      fetchProviders()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  async function handleToggle(p: DnsProvider) {
    try {
      await updateDnsProvider(p.id, { enabled: !p.enabled })
      fetchProviders()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  function getProviderTypeName(id: string) {
    return providerTypes.find(pt => pt.id === id)?.name || id
  }

  const selectedProviderType = providerTypes.find(pt => pt.id === formProvider)

  return (
    <div className="space-y-4">
      <div>
        <div className="flex items-center justify-between">
          <h1 className="text-sm font-medium">{t('ddns.dnsProvider.title')}</h1>
          <button onClick={openAdd}
            className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90">
            {t('ddns.dnsProvider.addProvider')}
          </button>
        </div>
        <p className="text-sm text-muted-foreground mt-1.5">
          {t('ddns.dnsProvider.desc')}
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
                <th className="pb-2 px-2 font-medium">{t('common.name')}</th>
                <th className="pb-2 px-2 font-medium">{t('ddns.dnsProvider.providerType')}</th>
                <th className="pb-2 px-2 font-medium">{t('common.enabled')}</th>
                <th className="pb-2 px-2 font-medium">{t('common.action')}</th>
              </tr>
            </thead>
            <tbody>
              {providers.map(p => (
                <tr key={p.id} className="border-b last:border-0">
                  <td className="py-3 px-2 font-medium">{p.name}</td>
                  <td className="py-3 px-2">
                    <span className="text-xs px-2 py-0.5 rounded-full bg-blue-100 text-blue-700 whitespace-nowrap">
                      {getProviderTypeName(p.provider)}
                    </span>
                  </td>
                  <td className="py-3 px-2">
                    <button onClick={() => handleToggle(p)}
                      className={`text-xs px-2 py-0.5 rounded-full cursor-pointer ${
                        p.enabled
                          ? 'bg-emerald-100 text-emerald-700'
                          : 'bg-gray-100 text-gray-500'
                      }`}>
                      {p.enabled ? t('common.enabled') : t('common.disabled')}
                    </button>
                  </td>
                  <td className="py-3 px-2">
                    <div className="flex items-center gap-2">
                      <button onClick={() => openEdit(p)}
                        className="text-xs text-muted-foreground hover:text-foreground">{t('common.edit')}</button>
                      <button onClick={() => handleDelete(p.id)}
                        className="text-xs text-destructive hover:text-destructive/80">{t('common.delete')}</button>
                    </div>
                  </td>
                </tr>
              ))}
              {providers.length === 0 && (
                <tr><td colSpan={4} className="py-8 text-center text-muted-foreground">{t('ddns.dnsProvider.noProviders')}</td></tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {dialogOpen && (
        <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
          <div className="bg-background rounded-lg p-6 w-full max-w-md space-y-4 shadow-lg max-h-[85vh] overflow-y-auto">
            <h2 className="text-base font-medium">{editId ? t('ddns.dnsProvider.editProvider') : t('ddns.dnsProvider.addProvider')}</h2>

            <div>
              <label className="text-sm font-medium">{t('ddns.dnsProvider.providerName')}</label>
              <input value={formName} onChange={e => setFormName(e.target.value)}
                placeholder={t('ddns.dnsProvider.namePlaceholder')}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
            </div>

            {!editId && (
              <div>
                <label className="text-sm font-medium">{t('ddns.dnsProvider.providerType')}</label>
                <select value={formProvider} onChange={e => handleProviderTypeChange(e.target.value)}
                  className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
                  <option value="">{t('ddns.dnsProvider.selectType')}</option>
                  {providerTypes.map(pt => (
                    <option key={pt.id} value={pt.id}>{pt.name}</option>
                  ))}
                </select>
              </div>
            )}

            {editId && (
              <div>
                <label className="text-sm font-medium">{t('ddns.dnsProvider.providerType')}</label>
                <div className="mt-1 px-3 py-2 text-sm border rounded-md bg-muted text-muted-foreground">
                  {getProviderTypeName(formProvider)}
                </div>
              </div>
            )}

            {selectedProviderType && (
              <div className="space-y-3">
                <label className="text-sm font-medium">{t('ddns.dnsProvider.credentials')}</label>
                <p className="text-xs text-muted-foreground">{t('ddns.dnsProvider.credentialHint')}</p>
                {Object.entries(selectedProviderType.credentials_format).map(([key, label]) => (
                  <div key={key}>
                    <label className="text-xs text-muted-foreground">{label}</label>
                    {key === 'key' || key === 'secret_key' || key === 'access_key_secret' || key === 'api_token' ? (
                      <input type="password" value={formCredentials[key] || ''} onChange={e => updateCredential(key, e.target.value)}
                        placeholder={editId ? '••••••••' : label}
                        className="mt-0.5 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono" />
                    ) : key === 'algorithm' ? (
                      <select value={formCredentials[key] || 'hmac-sha256'} onChange={e => updateCredential(key, e.target.value)}
                        className="mt-0.5 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
                        <option value="hmac-md5">hmac-md5</option>
                        <option value="hmac-sha1">hmac-sha1</option>
                        <option value="hmac-sha256">hmac-sha256</option>
                        <option value="hmac-sha384">hmac-sha384</option>
                        <option value="hmac-sha512">hmac-sha512</option>
                      </select>
                    ) : key === 'protocol' ? (
                      <select value={formCredentials[key] || 'tcp'} onChange={e => updateCredential(key, e.target.value)}
                        className="mt-0.5 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
                        <option value="tcp">TCP</option>
                        <option value="udp">UDP</option>
                      </select>
                    ) : (
                      <input value={formCredentials[key] || ''} onChange={e => updateCredential(key, e.target.value)}
                        placeholder={label}
                        className="mt-0.5 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono" />
                    )}
                  </div>
                ))}
              </div>
            )}

            <div className="flex items-center gap-2">
              <input type="checkbox" id="dns-provider-enabled" checked={formEnabled}
                onChange={e => setFormEnabled(e.target.checked)}
                className="rounded" />
              <label htmlFor="dns-provider-enabled" className="text-sm">{t('common.enabled')}</label>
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
