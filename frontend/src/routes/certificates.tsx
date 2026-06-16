import { createFileRoute } from '@tanstack/react-router'
import { useEffect, useState, useRef } from 'react'
import { getCerts, deleteCert, uploadCertFile, issueCert, issueCertDns, getCertStatus, getDnsProviders, getRoutes, updateCert, downloadCert, revokeCert } from '@/lib/api'
import type { CertEntry, DnsProvider } from '@/lib/api'
import { useI18n } from '@/i18n'
import { formatDate as formatDateUtil, parseUTCTime } from '@/lib/utils'
import { toast } from 'sonner'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'

export const Route = createFileRoute('/certificates')({
  component: Certificates,
})

function Certificates() {
  const { t } = useI18n()
  const [certs, setCerts] = useState<CertEntry[]>([])
  const [loadError, setLoadError] = useState('')
  const [issueOpen, setIssueOpen] = useState(false)
  const [uploadOpen, setUploadOpen] = useState(false)
  const [domain, setDomain] = useState('')
  const [challengeType, setChallengeType] = useState<'http-01' | 'dns-01'>('http-01')
  const [dnsProviders, setDnsProviders] = useState<DnsProvider[]>([])
  const [selectedDnsProviderId, setSelectedDnsProviderId] = useState<number>(0)
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null)
  const [issueStatus, setIssueStatus] = useState<Record<string, string>>({})
  const pollingRef = useRef<Record<string, ReturnType<typeof setInterval>>>({})

  const [upDomain, setUpDomain] = useState('')
  const [upCertFile, setUpCertFile] = useState<File | null>(null)
  const [upKeyFile, setUpKeyFile] = useState<File | null>(null)
  const [uploading, setUploading] = useState(false)
  const [usedCertIds, setUsedCertIds] = useState<Set<number>>(new Set())
  const [renewTarget, setRenewTarget] = useState<CertEntry | null>(null)
  const [renewAutoRenew, setRenewAutoRenew] = useState(true)
  const [renewDays, setRenewDays] = useState(0)
  const [revokeTarget, setRevokeTarget] = useState<CertEntry | null>(null)
  const [revoking, setRevoking] = useState(false)
  const [renewSaving, setRenewSaving] = useState(false)

  async function fetchCerts() {
    try {
      const data = await getCerts()
      setCerts(data.items || [])
      setLoadError('')
      // 同时获取路由列表，判断证书使用状态
      try {
        const routesData = await getRoutes()
        const usedIds = new Set<number>()
        for (const r of routesData.items || []) {
          if (r.ssl_enabled && r.ssl_cert_id) usedIds.add(r.ssl_cert_id)
        }
        setUsedCertIds(usedIds)
      } catch { /* ignore */ }
    } catch (err: any) {
      setLoadError(err.message)
    }
  }

  useEffect(() => {
    fetchCerts()
    return () => { Object.values(pollingRef.current).forEach(clearInterval) }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  function startPolling(d: string) {
    if (pollingRef.current[d]) return
    const interval = setInterval(async () => {
      const res = await getCertStatus(d)
      setIssueStatus(prev => ({ ...prev, [d]: res.status }))
      if (res.status === 'success' || res.status === 'failed') {
        clearInterval(pollingRef.current[d])
        delete pollingRef.current[d]
        fetchCerts()
        if (res.status === 'success') {
          toast.success(t('certs.issueSuccess'))
        } else {
          toast.error(t('certs.issueFailed'))
        }
      }
    }, 2000)
    pollingRef.current[d] = interval
  }

  async function handleIssue() {
    try {
      if (challengeType === 'dns-01') {
        if (!selectedDnsProviderId) { toast.error(t('certs.dnsProviderRequired')); return }
        await issueCertDns(domain, selectedDnsProviderId)
      } else {
        await issueCert(domain)
      }
      setIssueStatus(prev => ({ ...prev, [domain]: 'pending' }))
      setIssueOpen(false)
      startPolling(domain)
      toast.info(t('certs.issuing'))
      setDomain('')
      setChallengeType('http-01')
      setSelectedDnsProviderId(0)
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  async function openIssueDialog() {
    setChallengeType('http-01')
    setSelectedDnsProviderId(0)
    setDomain('')
    try {
      const data = await getDnsProviders()
      setDnsProviders(data.items || [])
    } catch { /* ignore */ }
    setIssueOpen(true)
  }

  async function handleUpload() {
    if (!upDomain.trim()) { toast.error(t('certs.domainRequired')); return }
    if (!upCertFile) { toast.error(t('certs.selectCertFile')); return }
    if (!upKeyFile) { toast.error(t('certs.selectKeyFile')); return }
    setUploading(true)
    try {
      await uploadCertFile(upDomain.trim(), upCertFile, upKeyFile)
      setUploadOpen(false)
      setUpDomain(''); setUpCertFile(null); setUpKeyFile(null)
      fetchCerts()
    } catch (err: any) {
      toast.error(err.message)
    }
    setUploading(false)
  }

  async function handleDelete(d: string) {
    try {
      await deleteCert(d)
      setDeleteTarget(null)
      fetchCerts()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  function openRenewDialog(cert: CertEntry) {
    setRenewTarget(cert)
    setRenewAutoRenew(cert.auto_renew)
    setRenewDays(cert.renew_before_days)
    setRenewSaving(false)
  }

  async function handleRenewSave() {
    if (!renewTarget) return
    setRenewSaving(true)
    try {
      await updateCert(renewTarget.id, {
        auto_renew: renewAutoRenew,
        renew_before_days: renewDays,
      })
      setRenewTarget(null)
      fetchCerts()
      toast.success(t('certs.renewSaved'))
    } catch (err: any) {
      toast.error(err.message)
    }
    setRenewSaving(false)
  }

  async function handleDownload(cert: CertEntry) {
    try {
      const blob = await downloadCert(cert.id)
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `${cert.domain}.zip`
      a.click()
      URL.revokeObjectURL(url)
    } catch {
      toast.error(t('certs.downloadFailed'))
    }
  }

  function statusBadge(domain: string) {
    const s = issueStatus[domain]
    if (!s) return null
    const map: Record<string, string> = {
      pending: 'bg-yellow-100 text-yellow-700',
      success: 'bg-green-100 text-green-700',
      failed:  'bg-red-100 text-red-600',
    }
    const label: Record<string, string> = {
      pending: t('certs.issuing'),
      success: t('certs.issueSuccess'),
      failed:  t('certs.issueFailed'),
    }
    return (
      <span className={`text-xs px-2 py-0.5 rounded-full ${map[s]}`}>
        {label[s]}
      </span>
    )
  }

  function formatExpiry(expires_at: string | null) {
    if (!expires_at) return null
    const d = parseUTCTime(expires_at)
    if (!d) return <span className="text-xs text-muted-foreground">{expires_at}</span>
    const now = new Date()
    const days = Math.ceil((d.getTime() - now.getTime()) / (1000 * 60 * 60 * 24))
    if (days < 0) return <span className="text-xs text-red-600">{t('certs.expired', { days: -days })}</span>
    if (days < 30) return <span className="text-xs text-yellow-600">{t('certs.remaining', { days })}</span>
    return <span className="text-xs text-muted-foreground">{d.toLocaleDateString()}</span>
  }

  function formatDate(dateStr: string) {
    return formatDateUtil(dateStr)
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-sm font-medium">{t('certs.title')}</h1>
        <div className="flex items-center gap-2">
          <button onClick={() => setUploadOpen(true)}
            className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent">
            {t('certs.uploadCert')}
          </button>
          <button onClick={() => openIssueDialog()}
            className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90">
            {t('certs.autoIssue')}
          </button>
        </div>
      </div>

      {loadError && (
        <div className="border border-destructive/50 rounded-lg p-4 text-sm text-destructive">
          {loadError}
        </div>
      )}

      <div className="space-y-2">
        {certs.map(c => {
          const isUsed = usedCertIds.has(c.id)
          return (
          <div key={c.id} className="border rounded-lg p-4 flex items-center justify-between gap-4 min-w-0">
            <div className="space-y-1 min-w-0 flex-1">
              <div className="flex items-center gap-2 flex-wrap">
                <div className={`w-2 h-2 rounded-full shrink-0 ${isUsed ? 'bg-green-500 animate-pulse' : 'bg-gray-300'}`} title={isUsed ? t('certs.inUse') : t('certs.notUsed')} />
                <span className="font-medium text-sm">{c.domain}</span>
                {formatExpiry(c.expires_at)}
                {statusBadge(c.domain)}
                {c.challenge_type === 'dns-01' ? (
                  <span className="text-xs px-2 py-0.5 rounded-full bg-purple-100 text-purple-700">
                    DNS-01
                  </span>
                ) : (
                  <span className="text-xs px-2 py-0.5 rounded-full bg-cyan-100 text-cyan-700">
                    HTTP-01
                  </span>
                )}
                {c.auto_renew ? (
                  <span className="text-xs px-2 py-0.5 rounded-full bg-blue-100 text-blue-700">
                    {t('certs.autoRenew')}
                  </span>
                ) : (
                  <span className="text-xs px-2 py-0.5 rounded-full bg-gray-100 text-gray-500">
                    {t('certs.autoRenewOff')}
                  </span>
                )}
                {c.revoked && (
                  <span className="text-xs px-2 py-0.5 rounded-full bg-red-100 text-red-700">
                    {t('certs.revokedCert')}
                  </span>
                )}
                <Tooltip>
                  <TooltipTrigger asChild>
                    <span className="cursor-help text-muted-foreground hover:text-foreground text-sm">ⓘ</span>
                  </TooltipTrigger>
                  <TooltipContent side="top" className="max-w-xs">
                    <div
                      className="space-y-1 text-xs cursor-pointer"
                      onClick={() => {
                        const lines = []
                        if (c.issuer) lines.push(`${t('certs.issuer')}: ${c.issuer}`)
                        if (c.fingerprint) lines.push(`${t('certs.fingerprint')}: ${c.fingerprint}`)
                        if (c.created_at) lines.push(`${t('certs.createdAt')}: ${formatDate(c.created_at)}`)
                        navigator.clipboard.writeText(lines.join('\n')).then(() => toast.success(t('certs.copied')))
                      }}
                      title={t('certs.clickToCopy')}
                    >
                      {c.issuer && <p><span className="opacity-70">{t('certs.issuer')}:</span> {c.issuer}</p>}
                      {c.fingerprint && <p><span className="opacity-70">{t('certs.fingerprint')}:</span> <span className="font-mono">{c.fingerprint.length > 24 ? c.fingerprint.slice(0, 24) + '…' : c.fingerprint}</span></p>}
                      {c.created_at && <p><span className="opacity-70">{t('certs.createdAt')}:</span> {formatDate(c.created_at)}</p>}
                      <p className="opacity-50 pt-1 border-t border-border/30">{t('certs.clickToCopy')}</p>
                    </div>
                  </TooltipContent>
                </Tooltip>
              </div>
              <p className="text-xs text-muted-foreground font-mono truncate">{c.cert_path}</p>
            </div>
            <div className="grid grid-cols-2 gap-x-3 gap-y-1 shrink-0 sm:flex sm:gap-3">
              <button onClick={() => openRenewDialog(c)}
                className="text-xs text-muted-foreground hover:text-foreground hover:underline">{t('certs.manageRenew')}</button>
              <button onClick={() => handleDownload(c)}
                className="text-xs text-muted-foreground hover:text-foreground hover:underline">{t('certs.download')}</button>
              {!c.revoked && (
                <button onClick={() => setRevokeTarget(c)}
                  className="text-xs text-orange-600 hover:underline">{t('certs.tryRevoke')}</button>
              )}
              <button onClick={() => setDeleteTarget(c.domain)}
                className="text-xs text-destructive hover:underline">{t('common.delete')}</button>
            </div>
          </div>
          )
        })}
        {certs.length === 0 && (
          <div className="py-12 text-center text-sm text-muted-foreground">{t('certs.noCerts')}</div>
        )}
      </div>

      {issueOpen && (
        <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
          <div className="bg-background rounded-lg p-6 w-full max-w-md space-y-4 shadow-lg">
            <h2 className="text-base font-medium">{t('certs.issueTitle')}</h2>

            <div>
              <label className="text-xs text-muted-foreground">{t('certs.challengeType')}</label>
              <div className="mt-1 space-y-2">
                <label className="flex items-start gap-2 cursor-pointer">
                  <input type="radio" name="challengeType" value="http-01"
                    checked={challengeType === 'http-01'}
                    onChange={() => setChallengeType('http-01')}
                    className="mt-0.5" />
                  <div>
                    <div className="text-sm font-medium">{t('certs.http01')}</div>
                    <div className="text-xs text-muted-foreground">{t('certs.issueHint')}</div>
                  </div>
                </label>
                <label className="flex items-start gap-2 cursor-pointer">
                  <input type="radio" name="challengeType" value="dns-01"
                    checked={challengeType === 'dns-01'}
                    onChange={() => setChallengeType('dns-01')}
                    className="mt-0.5" />
                  <div>
                    <div className="text-sm font-medium">{t('certs.dns01')}</div>
                    <div className="text-xs text-muted-foreground">{t('certs.dns01Hint')}</div>
                  </div>
                </label>
              </div>
            </div>

            <div>
              <label className="text-xs text-muted-foreground">{t('certs.domain')}</label>
              <input value={domain} onChange={e => setDomain(e.target.value)}
                placeholder="example.com"
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
            </div>

            {challengeType === 'dns-01' && (
              <div>
                <label className="text-xs text-muted-foreground">{t('certs.selectDnsProvider')}</label>
                <select value={selectedDnsProviderId} onChange={e => setSelectedDnsProviderId(Number(e.target.value))}
                  className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
                  <option value={0}>-- {t('certs.selectDnsProvider')} --</option>
                  {dnsProviders.filter(p => p.enabled).map(p => (
                    <option key={p.id} value={p.id}>{p.name}</option>
                  ))}
                </select>
                <p className="text-xs text-muted-foreground mt-1">{t('certs.dnsProviderHint')}</p>
              </div>
            )}

            <div className="flex items-center gap-2 justify-end">
              <button onClick={() => { setIssueOpen(false); setDomain(''); setChallengeType('http-01'); setSelectedDnsProviderId(0) }}
                className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent">{t('common.cancel')}</button>
              <button onClick={handleIssue}
                className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90">{t('certs.startIssue')}</button>
            </div>
          </div>
        </div>
      )}

      {uploadOpen && (
        <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
          <div className="bg-background rounded-lg p-6 w-full max-w-md space-y-4 shadow-lg">
            <h2 className="text-base font-medium">{t('certs.uploadTitle')}</h2>
            <p className="text-xs text-muted-foreground">{t('certs.uploadHint')}</p>
            <div>
              <label className="text-xs text-muted-foreground">{t('certs.domain')}</label>
              <input value={upDomain} onChange={e => setUpDomain(e.target.value)}
                placeholder="example.com" disabled={uploading}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
            </div>
            <div>
              <label className="text-xs text-muted-foreground">{t('certs.certFile')}</label>
              <input type="file" accept=".pem,.crt,.cer,.cert"
                onChange={e => setUpCertFile(e.target.files?.[0] || null)} disabled={uploading}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50 file:mr-3 file:py-0.5 file:px-2 file:rounded file:border-0 file:text-xs file:bg-primary file:text-primary-foreground" />
            </div>
            <div>
              <label className="text-xs text-muted-foreground">{t('certs.keyFile')}</label>
              <input type="file" accept=".pem,.key"
                onChange={e => setUpKeyFile(e.target.files?.[0] || null)} disabled={uploading}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50 file:mr-3 file:py-0.5 file:px-2 file:rounded file:border-0 file:text-xs file:bg-primary file:text-primary-foreground" />
            </div>
            <div className="flex items-center gap-2 justify-end">
              <button onClick={() => { setUploadOpen(false); setUpDomain(''); setUpCertFile(null); setUpKeyFile(null) }}
                className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent disabled:opacity-50" disabled={uploading}>{t('common.cancel')}</button>
              <button onClick={handleUpload} disabled={uploading}
                className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50">
                {uploading ? t('certs.uploading') : t('certs.confirmUpload')}
              </button>
            </div>
          </div>
        </div>
      )}

      {revokeTarget && (
        <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
          <div className="bg-background rounded-lg p-6 w-full max-w-sm space-y-4 shadow-lg">
            <h2 className="text-base font-medium">{t('certs.confirmRevoke')}</h2>
            <p className="text-sm text-muted-foreground">{t('certs.confirmRevokeMsg', { domain: revokeTarget.domain })}</p>
            <div className="flex items-center gap-2 justify-end">
              <button onClick={() => setRevokeTarget(null)}
                className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent">{t('common.cancel')}</button>
              <button onClick={async () => {
                setRevoking(true)
                try {
                  const res = await revokeCert(revokeTarget.id)
                  if (res.ok) {
                    setRevokeTarget(null)
                    fetchCerts()
                    toast.success(t('certs.revokeSuccess'))
                  }
                } catch (err: any) {
                  toast.error(`${t('certs.revokeFailed')}: ${err.message}`)
                } finally {
                  setRevoking(false)
                }
              }} disabled={revoking}
                className="px-3 py-1.5 text-sm rounded-md bg-orange-600 text-white hover:bg-orange-700 disabled:opacity-50">{revoking ? '...' : t('certs.confirmRevokeBtn')}</button>
            </div>
          </div>
        </div>
      )}

      {deleteTarget && (
        <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
          <div className="bg-background rounded-lg p-6 w-full max-w-sm space-y-4 shadow-lg">
            <h2 className="text-base font-medium">{t('certs.confirmDelete')}</h2>
            <p className="text-sm text-muted-foreground">{t('certs.confirmDeleteMsg', { domain: deleteTarget })}</p>
            <div className="flex items-center gap-2 justify-end">
              <button onClick={() => setDeleteTarget(null)}
                className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent">{t('common.cancel')}</button>
              <button onClick={() => handleDelete(deleteTarget)}
                className="px-3 py-1.5 text-sm rounded-md bg-destructive text-destructive-foreground hover:bg-destructive/90">{t('certs.confirmDeleteBtn')}</button>
            </div>
          </div>
        </div>
      )}

      {renewTarget && (
        <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
          <div className="bg-background rounded-lg p-6 w-full max-w-sm space-y-4 shadow-lg">
            <h2 className="text-base font-medium">{t('certs.manageRenewTitle', { domain: renewTarget.domain })}</h2>
            <div>
              <label className="flex items-center gap-2 cursor-pointer">
                <input type="checkbox" checked={renewAutoRenew} onChange={e => setRenewAutoRenew(e.target.checked)} />
                <span className="text-sm">{t('certs.autoRenew')}</span>
              </label>
              <p className="text-xs text-muted-foreground mt-1 ml-6">{t('certs.autoRenewHint')}</p>
            </div>
            <div>
              <label className="text-xs text-muted-foreground">{t('certs.renewBeforeDays')}</label>
              <input type="number" min={0} value={renewDays} onChange={e => setRenewDays(Number(e.target.value))}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
              <p className="text-xs text-muted-foreground mt-1">{t('certs.renewBeforeDaysHint')}</p>
            </div>
            <div className="flex items-center gap-2 justify-end">
              <button onClick={() => setRenewTarget(null)}
                className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent">{t('common.cancel')}</button>
              <button onClick={handleRenewSave} disabled={renewSaving}
                className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50">
                {renewSaving ? t('common.saving') : t('common.confirm')}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
