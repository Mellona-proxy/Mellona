import { createFileRoute } from '@tanstack/react-router'
import { useEffect, useState, useCallback, useRef } from 'react'
import { GlobeIcon, UploadIcon, TrashIcon, SearchIcon, RefreshCwIcon, KeyIcon } from 'lucide-react'
import {
  getGeoIpStatus,
  uploadGeoIpDb,
  getGeoIpCountries,
  importGeoIpCountry,
  getGeoIpRules,
  deleteGeoIpRule,
  getGeoIpLicenseKeyStatus,
  saveGeoIpLicenseKey,
  downloadGeoIpFromApi,
} from '@/lib/api'
import type { GeoIpStatus, GeoIpCountry, GeoIpRule } from '@/lib/api'
import { useI18n } from '@/i18n'
import { StatusDot } from '@/components/status-dot'
import { toast } from 'sonner'

export const Route = createFileRoute('/access-lists/geo-filter')({
  component: GeoFilterPage,
})

function GeoFilterPage() {
  const { t } = useI18n()
  const [status, setStatus] = useState<GeoIpStatus | null>(null)
  const [rules, setRules] = useState<GeoIpRule[]>([])
  const [countries, setCountries] = useState<GeoIpCountry[]>([])
  const [loading, setLoading] = useState(false)
  const [loadError, setLoadError] = useState('')

  const [importOpen, setImportOpen] = useState(false)
  const [importCountry, setImportCountry] = useState('')
  const [importRuleType, setImportRuleType] = useState<'whitelist' | 'blacklist'>('whitelist')
  const [importName, setImportName] = useState('')
  const [importing, setImporting] = useState(false)
  const [countrySearch, setCountrySearch] = useState('')

  const fileInputRef = useRef<HTMLInputElement>(null)
  const [uploading, setUploading] = useState(false)

  const [licenseKeyConfigured, setLicenseKeyConfigured] = useState(false)
  const [licenseKeyMasked, setLicenseKeyMasked] = useState('')
  const [accountIdMasked, setAccountIdMasked] = useState('')
  const [licenseKeyOpen, setLicenseKeyOpen] = useState(false)
  const [accountIdInput, setAccountIdInput] = useState('')
  const [licenseKeyInput, setLicenseKeyInput] = useState('')
  const [autoUpdateDays, setAutoUpdateDays] = useState(7)
  const [lastAutoUpdate, setLastAutoUpdate] = useState('')
  const [savingKey, setSavingKey] = useState(false)
  const [downloading, setDownloading] = useState(false)

  const fetchStatus = useCallback(async () => {
    try {
      const s = await getGeoIpStatus()
      setStatus(s)
    } catch { /* ignore */ }
  }, [])

  const fetchRules = useCallback(async () => {
    setLoading(true)
    setLoadError('')
    try {
      const data = await getGeoIpRules()
      setRules(data.rules || [])
    } catch (err: any) {
      setLoadError(err.message)
    }
    setLoading(false)
  }, [])

  const fetchLicenseKeyStatus = useCallback(async () => {
    try {
      const data = await getGeoIpLicenseKeyStatus()
      setLicenseKeyConfigured(data.configured)
      setLicenseKeyMasked(data.masked_key)
      setAccountIdMasked(data.masked_account_id)
      setAutoUpdateDays(data.auto_update_days || 7)
      setLastAutoUpdate(data.last_auto_update || '')
    } catch { /* ignore */ }
  }, [])

  const fetchCountries = useCallback(async () => {
    try {
      const data = await getGeoIpCountries()
      setCountries(data.countries || [])
    } catch { /* ignore */ }
  }, [])

  useEffect(() => {
    fetchStatus()
    fetchRules()
    fetchLicenseKeyStatus()
  }, [fetchStatus, fetchRules, fetchLicenseKeyStatus])

  useEffect(() => {
    if (importOpen && status?.loaded) {
      fetchCountries()
    }
  }, [importOpen, status?.loaded, fetchCountries])

  async function handleUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0]
    if (!file) return
    setUploading(true)
    try {
      await uploadGeoIpDb(file)
      await fetchStatus()
      await fetchRules()
    } catch (err: any) {
      toast.error(t('geoFilter.uploadFailed', { error: err.message }))
    }
    setUploading(false)
    if (fileInputRef.current) fileInputRef.current.value = ''
  }

  async function handleSaveLicenseKey() {
    if (!accountIdInput.trim()) { toast.error(t('geoFilter.accountIdRequired')); return }
    if (!licenseKeyInput.trim()) { toast.error(t('geoFilter.licenseKeyRequired')); return }
    if (autoUpdateDays < 1 || autoUpdateDays > 365) { toast.error(t('geoFilter.autoUpdateRange')); return }
    setSavingKey(true)
    try {
      await saveGeoIpLicenseKey(accountIdInput.trim(), licenseKeyInput.trim(), autoUpdateDays)
      setLicenseKeyOpen(false)
      setAccountIdInput('')
      setLicenseKeyInput('')
      fetchLicenseKeyStatus()
    } catch (err: any) {
      toast.error(err.message)
    }
    setSavingKey(false)
  }

  async function handleDownloadFromApi() {
    setDownloading(true)
    try {
      await downloadGeoIpFromApi()
      await fetchStatus()
      await fetchRules()
    } catch (err: any) {
      toast.error(t('geoFilter.downloadFailed', { error: err.message }))
    }
    setDownloading(false)
  }

  async function handleImport() {
    if (!importCountry) { toast.error(t('geoFilter.selectCountryRequired')); return }
    setImporting(true)
    try {
      await importGeoIpCountry({
        country_code: importCountry,
        rule_type: importRuleType,
        name: importName || undefined,
      })
      setImportOpen(false)
      setImportCountry('')
      setImportName('')
      fetchRules()
    } catch (err: any) {
      toast.error(err.message)
    }
    setImporting(false)
  }

  async function handleDelete(id: number, name: string) {
    if (!confirm(t('geoFilter.confirmDeleteRule', { name }))) return
    try {
      await deleteGeoIpRule(id)
      fetchRules()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  const filteredCountries = countrySearch
    ? countries.filter(c =>
        c.code.toLowerCase().includes(countrySearch.toLowerCase()) ||
        c.name.includes(countrySearch)
      )
    : countries

  return (
    <div className="space-y-4">
      <div>
        <div className="flex items-center justify-between">
          <h1 className="text-sm font-medium">{t('accessLists.geoFilter.title')}</h1>
          <div className="grid grid-cols-2 sm:flex sm:flex-wrap sm:justify-end gap-2">
          <button onClick={() => setLicenseKeyOpen(true)}
            className={`px-3 py-1.5 text-sm rounded-md border hover:bg-accent flex items-center gap-1.5 ${licenseKeyConfigured ? 'text-emerald-700 border-emerald-200' : ''}`}>
            <KeyIcon className="size-3.5" />
            {licenseKeyConfigured ? t('geoFilter.keyConfigured') : t('geoFilter.configureKey')}
          </button>
          <button onClick={() => fileInputRef.current?.click()}
            disabled={uploading}
            className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent disabled:opacity-50 flex items-center gap-1.5">
            <UploadIcon className="size-3.5" />
            {uploading ? t('geoFilter.uploading') : t('geoFilter.manualUpload')}
          </button>
          <input ref={fileInputRef} type="file" accept=".mmdb" onChange={handleUpload} className="hidden" />
          <button onClick={handleDownloadFromApi}
            disabled={!licenseKeyConfigured || downloading}
            className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent disabled:opacity-50 flex items-center gap-1.5">
            <RefreshCwIcon className={`size-3.5 ${downloading ? 'animate-spin' : ''}`} />
            {downloading ? t('geoFilter.downloading') : t('geoFilter.apiUpdate')}
          </button>
          <button onClick={() => setImportOpen(true)}
            disabled={!status?.loaded}
            className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50 flex items-center gap-1.5">
            <GlobeIcon className="size-3.5" />
            {t('geoFilter.importCountry')}
          </button>
        </div>
        </div>
        <p className="text-sm text-muted-foreground mt-1.5">
          {t('geoFilter.description')}
        </p>
      </div>

      {!status?.loaded && (
        <div className="rounded-lg border border-dashed border-border p-6 text-center">
          <GlobeIcon className="size-8 mx-auto text-muted-foreground mb-3" />
          <p className="text-sm text-muted-foreground mb-2">
            {t('geoFilter.pleaseGetDb')}
          </p>
          <p className="text-xs text-muted-foreground">
            {t('geoFilter.getDbHint')}
          </p>
        </div>
      )}

      {status?.loaded && (
        <div className="rounded-lg border bg-muted/30 p-3 flex items-center justify-between text-xs text-muted-foreground">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-0">
            <span className="relative flex h-2 w-2 mr-1">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75"></span>
              <span className="relative inline-flex rounded-full h-2 w-2 bg-emerald-500"></span>
            </span>
            {status.modified && (
              <span className="flex flex-col">
                <span>{t('geoFilter.versionLabel')}</span>
                <span>{status.modified}</span>
              </span>
            )}
            {licenseKeyConfigured && autoUpdateDays > 0 && lastAutoUpdate && (
              <span className="flex flex-col">
                <span>{t('geoFilter.lastAutoUpdateLabel')}</span>
                <span>{lastAutoUpdate}</span>
              </span>
            )}
          </div>
          <div className="flex items-center gap-3">
            {licenseKeyConfigured && (
              <button onClick={handleDownloadFromApi} disabled={downloading}
                className="text-primary hover:underline flex items-center gap-1">
                <RefreshCwIcon className={`size-3 ${downloading ? 'animate-spin' : ''}`} />
                {downloading ? t('geoFilter.updating') : t('geoFilter.updateNow')}
              </button>
            )}

          </div>
        </div>
      )}

      {loadError && (
        <div className="border border-destructive/50 rounded-lg p-4 text-sm text-destructive">{loadError}</div>
      )}

      {loading && <div className="text-sm text-muted-foreground py-4 text-center">{t('common.loading')}</div>}

      {!loading && rules.length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b text-muted-foreground text-left">
                <th className="pb-2 px-2 pl-6 font-medium">{t('common.name')}</th>
                <th className="pb-2 px-2 font-medium">{t('common.type')}</th>
                <th className="pb-2 px-2 font-medium">{t('geoFilter.country')}</th>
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
                  <td className="py-3 px-2">
                    <span className="text-xs px-2 py-0.5 rounded-full bg-blue-100 text-blue-700 font-mono uppercase">
                      {r.country_code}
                    </span>
                  </td>
                  <td className="py-3 px-2">
                    <button onClick={() => handleDelete(r.id, r.name)}
                      className="text-xs text-destructive hover:text-destructive/80 flex items-center gap-1">
                      <TrashIcon className="size-3" />
                      {t('common.delete')}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {!loading && status?.loaded && rules.length === 0 && (
        <div className="rounded-lg border border-dashed border-border p-6 text-center">
          <p className="text-sm text-muted-foreground">
            {t('geoFilter.noRules')}
          </p>
        </div>
      )}

      {licenseKeyOpen && (
        <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
          <div className="bg-background rounded-lg p-6 w-full max-w-md space-y-4 shadow-lg">
            <h2 className="text-base font-medium">{t('geoFilter.configureAccount')}</h2>
            <p className="text-xs text-muted-foreground">
              {t('geoFilter.accountHint')}
            </p>
            {licenseKeyConfigured && (
              <div className="rounded-md border bg-muted/30 p-3 text-xs space-y-1">
                <div>
                  <span className="text-muted-foreground">{t('geoFilter.accountId')}: </span>
                  <span className="font-mono">{accountIdMasked}</span>
                </div>
                <div>
                  <span className="text-muted-foreground">{t('geoFilter.licenseKey')}: </span>
                  <span className="font-mono">{licenseKeyMasked}</span>
                </div>
                {lastAutoUpdate && (
                  <div>
                    <span className="text-muted-foreground">{t('geoFilter.lastUpdate')}</span>
                    <span>{lastAutoUpdate}</span>
                  </div>
                )}
              </div>
            )}
            <div>
              <label className="text-sm font-medium">{t('geoFilter.accountId')}</label>
              <input value={accountIdInput} onChange={e => setAccountIdInput(e.target.value)}
                placeholder={t('geoFilter.accountIdPlaceholder')}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono" />
            </div>
            <div>
              <label className="text-sm font-medium">{t('geoFilter.licenseKey')}</label>
              <input value={licenseKeyInput} onChange={e => setLicenseKeyInput(e.target.value)}
                type="password"
                placeholder={t('geoFilter.licenseKeyPlaceholder')}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono" />
            </div>
            <div>
              <label className="text-sm font-medium">{t('geoFilter.autoUpdateInterval')}</label>
              <p className="text-xs text-muted-foreground mt-0.5 mb-1">
                {t('geoFilter.autoUpdateHint')}
              </p>
              <input type="number" min={0} max={365} value={autoUpdateDays}
                onChange={e => setAutoUpdateDays(Number(e.target.value))}
                className="w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
            </div>
            <div className="flex items-center gap-2 justify-end">
              <button onClick={() => { setLicenseKeyOpen(false); setAccountIdInput(''); setLicenseKeyInput('') }}
                className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent">{t('common.cancel')}</button>
              <button onClick={handleSaveLicenseKey} disabled={savingKey}
                className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50">
                {savingKey ? t('geoFilter.saving') : t('geoFilter.save')}
              </button>
            </div>
          </div>
        </div>
      )}

      {importOpen && (
        <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
          <div className="bg-background rounded-lg p-6 w-full max-w-md space-y-4 shadow-lg">
            <h2 className="text-base font-medium">{t('geoFilter.importTitle')}</h2>

            <div>
              <label className="text-sm font-medium">{t('common.ruleType')}</label>
              <select value={importRuleType} onChange={e => setImportRuleType(e.target.value as any)}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring">
                <option value="whitelist">{t('geoFilter.whitelistOption')}</option>
                <option value="blacklist">{t('geoFilter.blacklistOption')}</option>
              </select>
            </div>

            <div>
              <label className="text-sm font-medium">{t('geoFilter.selectCountry')}</label>
              <div className="mt-1 relative">
                <SearchIcon className="size-3.5 absolute left-2.5 top-2.5 text-muted-foreground" />
                <input value={countrySearch} onChange={e => setCountrySearch(e.target.value)}
                  placeholder={t('geoFilter.searchCountry')}
                  className="w-full pl-8 pr-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
              </div>
              <div className="mt-1 border rounded-md max-h-48 overflow-y-auto">
                {filteredCountries.length === 0 && (
                  <div className="px-3 py-2 text-xs text-muted-foreground">{t('geoFilter.noMatch')}</div>
                )}
                {filteredCountries.map(c => (
                  <div key={c.code}
                    onClick={() => setImportCountry(c.code)}
                    className={`px-3 py-1.5 text-sm cursor-pointer hover:bg-accent ${
                      importCountry === c.code ? 'bg-primary/10 text-primary font-medium' : ''
                    }`}>
                    {c.code} - {c.name}
                  </div>
                ))}
              </div>
              {importCountry && (
                <div className="mt-1 text-xs text-muted-foreground">
                  {t('geoFilter.selected')}: <span className="font-mono font-medium text-foreground">{importCountry}</span>
                </div>
              )}
            </div>

            <div>
              <label className="text-sm font-medium">{t('geoFilter.ruleNameOptional')}</label>
              <input value={importName} onChange={e => setImportName(e.target.value)}
                placeholder={importCountry ? `${importCountry} (${importCountry})` : t('geoFilter.autoGenerate')}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
            </div>

            <div className="flex items-center gap-2 justify-end">
              <button onClick={() => { setImportOpen(false); setImportCountry(''); setCountrySearch('') }}
                className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent">{t('common.cancel')}</button>
              <button onClick={handleImport} disabled={importing || !importCountry}
                className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50">
                {importing ? t('geoFilter.importing') : t('geoFilter.importBtn')}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
