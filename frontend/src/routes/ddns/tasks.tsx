import { createFileRoute } from '@tanstack/react-router'
import { useEffect, useState, useCallback } from 'react'
import { getDdnsTasks, addDdnsTask, updateDdnsTask, deleteDdnsTask, triggerDdnsTask, getDnsProviders, detectDdnsIp } from '@/lib/api'
import type { DdnsTask, DnsProvider, DetectedIp } from '@/lib/api'
import { useI18n } from '@/i18n'
import { formatTime } from '@/lib/utils'
import { toast } from 'sonner'

interface DomainEntry {
  host: string
  domain: string
}

export const Route = createFileRoute('/ddns/tasks')({
  component: DdnsTasksPage,
})

function DdnsTasksPage() {
  const { t } = useI18n()
  const [tasks, setTasks] = useState<DdnsTask[]>([])
  const [dnsProviders, setDnsProviders] = useState<DnsProvider[]>([])
  const [loading, setLoading] = useState(false)
  const [loadError, setLoadError] = useState('')
  const [triggeringId, setTriggeringId] = useState<number | null>(null)

  const [dialogOpen, setDialogOpen] = useState(false)
  const [editId, setEditId] = useState<number | null>(null)
  const [formName, setFormName] = useState('')
  const [formDnsProviderId, setFormDnsProviderId] = useState<number>(0)
  const [formDomainEntries, setFormDomainEntries] = useState<DomainEntry[]>([{ host: '', domain: '' }])
  const [formRecordType, setFormRecordType] = useState<'A' | 'AAAA'>('A')
  const [formIpSource, setFormIpSource] = useState<'interface' | 'auto' | 'manual'>('interface')
  const [formIpDetectUrl, setFormIpDetectUrl] = useState('')
  const [formInterfaceName, setFormInterfaceName] = useState('')
  const [formManualIp, setFormManualIp] = useState('')
  const [formTtl, setFormTtl] = useState(300)
  const [formCheckInterval, setFormCheckInterval] = useState(300)
  const [formEnabled, setFormEnabled] = useState(true)
  const [submitting, setSubmitting] = useState(false)
  const [detecting, setDetecting] = useState(false)
  const [detectedIps, setDetectedIps] = useState<DetectedIp[]>([])
  const [detectError, setDetectError] = useState('')

  const fetchData = useCallback(async () => {
    setLoading(true)
    setLoadError('')
    try {
      const [taskData, providerData] = await Promise.all([getDdnsTasks(), getDnsProviders()])
      setTasks(taskData.items || [])
      setDnsProviders(providerData.items || [])
    } catch (err: any) {
      setLoadError(err.message)
    }
    setLoading(false)
  }, [])

  useEffect(() => { fetchData() }, [fetchData])

  function openAdd() {
    if (dnsProviders.length === 0) {
      toast.error(t('ddns.tasks.noProvider'))
      return
    }
    setEditId(null)
    setFormName('')
    setFormDnsProviderId(dnsProviders[0]?.id || 0)
    setFormDomainEntries([{ host: '', domain: '' }])
    setFormRecordType('A')
    setFormIpSource('interface')
    setFormIpDetectUrl('')
    setFormInterfaceName('')
    setFormManualIp('')
    setFormTtl(300)
    setFormCheckInterval(300)
    setFormEnabled(true)
    setDetectedIps([])
    setDetectError('')
    setDialogOpen(true)
  }

  function openEdit(task: DdnsTask) {
    setEditId(task.id)
    setFormName(task.name)
    setFormDnsProviderId(task.dns_provider_id)
    let entries: DomainEntry[] = [{ host: '', domain: '' }]
    try {
      const parsed = JSON.parse(task.domains)
      if (Array.isArray(parsed) && parsed.length > 0 && parsed[0].host !== undefined && parsed[0].domain !== undefined) {
        entries = parsed
      }
    } catch { /* ignore */ }
    setFormDomainEntries(entries)
    setFormRecordType(task.record_type)
    setFormIpSource(task.ip_source as 'interface' | 'auto' | 'manual')
    setFormIpDetectUrl(task.ip_detect_url || '')
    setFormInterfaceName(task.ip_source === 'interface' ? (task.ip_detect_url || '') : '')
    setFormManualIp(task.manual_ip || '')
    setFormTtl(task.ttl)
    setFormCheckInterval(task.check_interval)
    setFormEnabled(task.enabled)
    setDetectedIps([])
    setDetectError('')
    setDialogOpen(true)
  }

  function addDomainEntry() {
    setFormDomainEntries([...formDomainEntries, { host: '', domain: '' }])
  }

  function removeDomainEntry(index: number) {
    if (formDomainEntries.length <= 1) return
    setFormDomainEntries(formDomainEntries.filter((_, i) => i !== index))
  }

  function updateDomainEntry(index: number, field: 'host' | 'domain', value: string) {
    const updated = [...formDomainEntries]
    updated[index] = { ...updated[index], [field]: value }
    setFormDomainEntries(updated)
  }

  async function handleDetectIp() {
    setDetecting(true)
    setDetectError('')
    setDetectedIps([])
    try {
      const params: any = {
        ip_source: formIpSource,
        record_type: formRecordType,
      }
      if (formIpSource === 'interface') {
        if (formInterfaceName) params.interface = formInterfaceName
      } else if (formIpSource === 'auto') {
        if (!formIpDetectUrl.trim()) {
          setDetectError(t('ddns.tasks.detectUrlRequired'))
          setDetecting(false)
          return
        }
        params.ip_detect_url = formIpDetectUrl
      }
      const res = await detectDdnsIp(params)
      setDetectedIps(res.ips || [])
      if (res.ips.length > 0 && formIpSource === 'interface') {
        const publicIp = res.ips.find(ip => ip.is_public)
        if (publicIp) setFormManualIp(publicIp.ip)
      }
      if (res.ips.length > 0 && formIpSource === 'auto') {
        setFormManualIp(res.ips[0].ip)
      }
    } catch (err: any) {
      setDetectError(err.message)
    }
    setDetecting(false)
  }

  async function handleSubmit() {
    if (!formName.trim()) { toast.error(t('ddns.tasks.nameRequired')); return }
    if (!formDnsProviderId) { toast.error(t('ddns.tasks.providerRequired')); return }
    const validEntries = formDomainEntries.filter(e => e.domain.trim())
    if (validEntries.length === 0) { toast.error(t('ddns.tasks.domainsRequired')); return }
    for (const entry of validEntries) {
      if (!entry.domain.includes('.')) {
        toast.error(t('ddns.tasks.domainFormatError'))
        return
      }
    }
    if (formIpSource === 'auto' && !formIpDetectUrl.trim()) { toast.error(t('ddns.tasks.detectUrlRequired')); return }
    if (formIpSource === 'manual' && !formManualIp.trim()) { toast.error(t('ddns.tasks.manualIpRequired')); return }

    setSubmitting(true)
    try {
      const domainsJson = JSON.stringify(validEntries.map(e => ({ host: e.host.trim(), domain: e.domain.trim() })))
      const data: any = {
        name: formName,
        dns_provider_id: formDnsProviderId,
        domains: domainsJson,
        record_type: formRecordType,
        ip_source: formIpSource,
        ttl: formTtl,
        check_interval: formCheckInterval,
        enabled: formEnabled,
      }
      if (formIpSource === 'interface') {
        data.ip_detect_url = formInterfaceName
        data.manual_ip = formManualIp
      } else if (formIpSource === 'auto') {
        data.ip_detect_url = formIpDetectUrl
      } else {
        data.manual_ip = formManualIp
      }
      if (editId) {
        await updateDdnsTask(editId, data)
      } else {
        await addDdnsTask(data)
      }
      setDialogOpen(false)
      fetchData()
    } catch (err: any) {
      toast.error(err.message)
    }
    setSubmitting(false)
  }

  async function handleDelete(id: number) {
    if (!confirm(t('ddns.tasks.confirmDelete'))) return
    try {
      await deleteDdnsTask(id)
      fetchData()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  async function handleToggle(task: DdnsTask) {
    try {
      await updateDdnsTask(task.id, { enabled: !task.enabled })
      fetchData()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  async function handleTrigger(id: number) {
    setTriggeringId(id)
    try {
      await triggerDdnsTask(id)
      fetchData()
    } catch (err: any) {
      toast.error(err.message)
    }
    setTriggeringId(null)
  }

  function getProviderName(id: number) {
    return dnsProviders.find(p => p.id === id)?.name || `#${id}`
  }

  function formatDomains(domainsStr: string) {
    try {
      const parsed = JSON.parse(domainsStr)
      if (Array.isArray(parsed) && parsed.length > 0 && parsed[0].host !== undefined) {
        return parsed.map((e: any) => {
          const fqdn = e.host && e.host !== '@' ? `${e.host}.${e.domain}` : e.domain
          return fqdn
        }).join(', ')
      }
      if (Array.isArray(parsed)) return parsed.join(', ')
    } catch { /* ignore */ }
    return domainsStr
  }

  return (
    <div className="space-y-4">
      <div>
        <div className="flex items-center justify-between">
          <h1 className="text-sm font-medium">{t('ddns.tasks.title')}</h1>
          <button onClick={openAdd}
            className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90">
            {t('ddns.tasks.addTask')}
          </button>
        </div>
        <p className="text-sm text-muted-foreground mt-1.5">
          {t('ddns.tasks.desc')}
        </p>
      </div>

      {loadError && (
        <div className="border border-destructive/50 rounded-lg p-4 text-sm text-destructive">{loadError}</div>
      )}

      {loading && <div className="text-sm text-muted-foreground py-4 text-center">{t('common.loading')}</div>}

      {!loading && (
        <div className="space-y-2">
          {tasks.map(task => (
            <div key={task.id} className="border rounded-lg p-4">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium text-sm">{task.name}</span>
                  <span className={`text-xs px-2 py-0.5 rounded-full ${
                    task.enabled ? 'bg-emerald-100 text-emerald-700' : 'bg-gray-100 text-gray-500'
                  }`}>
                    {task.enabled ? t('common.enabled') : t('common.disabled')}
                  </span>
                  <span className="text-xs px-2 py-0.5 rounded-full bg-blue-100 text-blue-700">
                    {task.record_type}
                  </span>
                  <span className="text-xs px-2 py-0.5 rounded-full bg-purple-100 text-purple-700">
                    {task.ip_source === 'interface' ? t('ddns.tasks.ipInterface') : task.ip_source === 'auto' ? t('ddns.tasks.ipApi') : t('ddns.tasks.ipManual')}
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <button onClick={() => handleTrigger(task.id)} disabled={triggeringId === task.id}
                    className="text-xs px-2 py-1 rounded border hover:bg-accent disabled:opacity-50">
                    {triggeringId === task.id ? t('ddns.tasks.triggering') : t('ddns.tasks.trigger')}
                  </button>
                  <button onClick={() => handleToggle(task)}
                    className="text-xs text-muted-foreground hover:text-foreground">
                    {task.enabled ? t('hosts.disable') : t('hosts.enable')}
                  </button>
                  <button onClick={() => openEdit(task)}
                    className="text-xs text-muted-foreground hover:text-foreground">{t('common.edit')}</button>
                  <button onClick={() => handleDelete(task.id)}
                    className="text-xs text-destructive hover:text-destructive/80">{t('common.delete')}</button>
                </div>
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs text-muted-foreground">
                <div className="break-all">
                  <span className="font-medium text-foreground">{t('ddns.tasks.dnsProvider')}:</span>{' '}
                  {getProviderName(task.dns_provider_id)}
                </div>
                <div className="break-all">
                  <span className="font-medium text-foreground">{t('ddns.tasks.domains')}:</span>{' '}
                  {formatDomains(task.domains)}
                </div>
                <div>
                  <span className="font-medium text-foreground">{t('ddns.tasks.lastIp')}:</span>{' '}
                  <span className="font-mono">{task.last_ip || '-'}</span>
                </div>
                <div>
                  <span className="font-medium text-foreground">{t('ddns.tasks.lastResult')}:</span>{' '}
                  {task.last_result || '-'}
                </div>
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs text-muted-foreground mt-1">
                <div>
                  <span className="font-medium text-foreground">{t('ddns.tasks.ttl')}:</span> {task.ttl}s
                </div>
                <div>
                  <span className="font-medium text-foreground">{t('ddns.tasks.checkInterval')}:</span> {task.check_interval}s
                </div>
                <div>
                  <span className="font-medium text-foreground">{t('ddns.tasks.lastCheck')}:</span> {formatTime(task.last_check_at)}
                </div>
                <div>
                  <span className="font-medium text-foreground">{t('ddns.tasks.lastUpdate')}:</span> {formatTime(task.last_update_at)}
                </div>
              </div>
            </div>
          ))}
          {tasks.length === 0 && (
            <div className="py-12 text-center text-sm text-muted-foreground">{t('ddns.tasks.noTasks')}</div>
          )}
        </div>
      )}

      {dialogOpen && (
        <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
          <div className="bg-background rounded-lg p-6 w-full max-w-md space-y-4 shadow-lg max-h-[85vh] overflow-y-auto">
            <h2 className="text-base font-medium">{editId ? t('ddns.tasks.editTask') : t('ddns.tasks.addTask')}</h2>

            <div>
              <label className="text-sm font-medium">{t('ddns.tasks.taskName')}</label>
              <input value={formName} onChange={e => setFormName(e.target.value)}
                placeholder={t('ddns.tasks.taskName')}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
            </div>

            <div>
              <label className="text-sm font-medium">{t('ddns.tasks.dnsProvider')}</label>
              <select value={formDnsProviderId} onChange={e => setFormDnsProviderId(Number(e.target.value))}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
                <option value={0}>{t('ddns.tasks.selectProvider')}</option>
                {dnsProviders.filter(p => p.enabled).map(p => (
                  <option key={p.id} value={p.id}>{p.name}</option>
                ))}
              </select>
            </div>

            <div>
              <label className="text-sm font-medium">{t('ddns.tasks.domains')}</label>
              <div className="mt-1 space-y-2">
                {formDomainEntries.map((entry, index) => (
                  <div key={index} className="flex items-center gap-2">
                    <input value={entry.host} onChange={e => updateDomainEntry(index, 'host', e.target.value)}
                      placeholder={t('ddns.tasks.hostPlaceholder')}
                      className="w-28 px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono" />
                    <span className="text-sm text-muted-foreground">.</span>
                    <input value={entry.domain} onChange={e => updateDomainEntry(index, 'domain', e.target.value)}
                      placeholder={t('ddns.tasks.domainPlaceholder')}
                      className="flex-1 px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono" />
                    {formDomainEntries.length > 1 && (
                      <button type="button" onClick={() => removeDomainEntry(index)}
                        className="text-xs text-destructive hover:text-destructive/80 px-1">✕</button>
                    )}
                  </div>
                ))}
                <button type="button" onClick={addDomainEntry}
                  className="text-xs text-primary hover:text-primary/80">+ {t('ddns.tasks.addDomain')}</button>
              </div>
              <p className="text-xs text-muted-foreground mt-1">{t('ddns.tasks.domainsHint')}</p>
            </div>

            <div>
              <label className="text-sm font-medium">{t('ddns.tasks.recordType')}</label>
              <select value={formRecordType} onChange={e => setFormRecordType(e.target.value as 'A' | 'AAAA')}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
                <option value="A">{t('ddns.tasks.recordA')}</option>
                <option value="AAAA">{t('ddns.tasks.recordAAAA')}</option>
              </select>
            </div>

            <div>
              <label className="text-sm font-medium">{t('ddns.tasks.ipSource')}</label>
              <select value={formIpSource} onChange={e => setFormIpSource(e.target.value as 'interface' | 'auto' | 'manual')}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
                <option value="interface">{t('ddns.tasks.ipInterface')}</option>
                <option value="auto">{t('ddns.tasks.ipApi')}</option>
                <option value="manual">{t('ddns.tasks.ipManual')}</option>
              </select>
            </div>

            {formIpSource === 'interface' && (
              <div className="space-y-3">
                <div>
                  <label className="text-sm font-medium">{t('ddns.tasks.interfaceName')}</label>
                  <input value={formInterfaceName} onChange={e => setFormInterfaceName(e.target.value)}
                    placeholder={t('ddns.tasks.interfaceNamePlaceholder')}
                    className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono" />
                  <p className="text-xs text-muted-foreground mt-1">{t('ddns.tasks.interfaceNameHint')}</p>
                </div>
                <div>
                  <label className="text-sm font-medium">{t('ddns.tasks.manualIp')}</label>
                  <div className="mt-1 flex items-center gap-2">
                    <input value={formManualIp} onChange={e => setFormManualIp(e.target.value)}
                      placeholder={t('ddns.tasks.manualIpPlaceholder')}
                      className="flex-1 px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono" />
                    <button type="button" onClick={handleDetectIp} disabled={detecting}
                      className="shrink-0 px-3 py-2 text-sm rounded-md border hover:bg-accent disabled:opacity-50">
                      {detecting ? t('ddns.tasks.detecting') : t('ddns.tasks.detectIp')}
                    </button>
                  </div>
                  {detectError && (
                    <div className="text-xs text-destructive mt-1">{detectError}</div>
                  )}
                  {detectedIps.length > 0 && (
                    <div className="mt-1 space-y-1">
                      {detectedIps.map((item, idx) => (
                        <button key={idx} type="button" onClick={() => setFormManualIp(item.ip)}
                          className={`w-full text-left px-3 py-1.5 text-xs rounded border hover:bg-accent font-mono flex items-center justify-between ${
                            formManualIp === item.ip ? 'border-primary bg-primary/5' : ''
                          }`}>
                          <span>{item.ip}</span>
                          <span className="flex items-center gap-2">
                            <span className="text-muted-foreground">{item.interface}</span>
                            <span className={`px-1.5 py-0.5 rounded text-[10px] ${
                              item.is_public ? 'bg-emerald-100 text-emerald-700' : 'bg-amber-100 text-amber-700'
                            }`}>
                              {item.is_public ? t('ddns.tasks.ipPublic') : t('ddns.tasks.ipPrivate')}
                            </span>
                          </span>
                        </button>
                      ))}
                    </div>
                  )}
                  <p className="text-xs text-muted-foreground mt-1">{t('ddns.tasks.manualIpHint')}</p>
                </div>
              </div>
            )}

            {formIpSource === 'auto' && (
              <div className="space-y-3">
                <div>
                  <label className="text-sm font-medium">{t('ddns.tasks.ipDetectUrl')}</label>
                  <input value={formIpDetectUrl} onChange={e => setFormIpDetectUrl(e.target.value)}
                    placeholder={t('ddns.tasks.ipDetectUrlPlaceholder')}
                    className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono" />
                </div>
                <div>
                  <label className="text-sm font-medium">{t('ddns.tasks.manualIp')}</label>
                  <div className="mt-1 flex items-center gap-2">
                    <input value={formManualIp} onChange={e => setFormManualIp(e.target.value)}
                      placeholder={t('ddns.tasks.manualIpPlaceholder')}
                      className="flex-1 px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono" />
                    <button type="button" onClick={handleDetectIp} disabled={detecting}
                      className="shrink-0 px-3 py-2 text-sm rounded-md border hover:bg-accent disabled:opacity-50">
                      {detecting ? t('ddns.tasks.detecting') : t('ddns.tasks.detectIp')}
                    </button>
                  </div>
                  {detectError && (
                    <div className="text-xs text-destructive mt-1">{detectError}</div>
                  )}
                  {detectedIps.length > 0 && (
                    <div className="mt-1 space-y-1">
                      {detectedIps.map((item, idx) => (
                        <div key={idx}
                          className={`px-3 py-1.5 text-xs rounded border font-mono flex items-center justify-between ${
                            formManualIp === item.ip ? 'border-primary bg-primary/5' : ''
                          }`}>
                          <span>{item.ip}</span>
                          <span className={`px-1.5 py-0.5 rounded text-[10px] ${
                            item.is_public ? 'bg-emerald-100 text-emerald-700' : 'bg-amber-100 text-amber-700'
                          }`}>
                            {item.is_public ? t('ddns.tasks.ipPublic') : t('ddns.tasks.ipPrivate')}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                  <p className="text-xs text-muted-foreground mt-1">{t('ddns.tasks.manualIpHint')}</p>
                </div>
              </div>
            )}

            {formIpSource === 'manual' && (
              <div>
                <label className="text-sm font-medium">{t('ddns.tasks.manualIp')}</label>
                <input value={formManualIp} onChange={e => setFormManualIp(e.target.value)}
                  placeholder={t('ddns.tasks.manualIpPlaceholder')}
                  className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono" />
              </div>
            )}

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="text-sm font-medium">{t('ddns.tasks.ttl')}</label>
                <input type="number" value={formTtl} onChange={e => setFormTtl(Number(e.target.value))}
                  min={60} className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
              </div>
              <div>
                <label className="text-sm font-medium">{t('ddns.tasks.checkInterval')}</label>
                <input type="number" value={formCheckInterval} onChange={e => setFormCheckInterval(Number(e.target.value))}
                  min={30} className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
              </div>
            </div>

            <div className="flex items-center gap-2">
              <input type="checkbox" id="ddns-enabled" checked={formEnabled}
                onChange={e => setFormEnabled(e.target.checked)}
                className="rounded" />
              <label htmlFor="ddns-enabled" className="text-sm">{t('common.enabled')}</label>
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
