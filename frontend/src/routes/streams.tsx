import { createFileRoute } from '@tanstack/react-router'
import { useEffect, useState } from 'react'
import { getStreams, addStream, updateStream, deleteStream, getCerts, issueCert, issueCertDns } from '@/lib/api'
import type { StreamEntry } from '@/lib/api'
import { StreamCertSelector } from '@/components/stream-cert-selector'
import type { StreamCertMode } from '@/components/stream-cert-selector'
import { TabbedFormDialog } from '@/components/form-dialog'
import { waitForCert } from '@/lib/cert-utils'
import { useCertData } from '@/lib/use-cert-data'
import { useI18n } from '@/i18n'
import { StatusDot } from '@/components/status-dot'
import { toast } from 'sonner'

export const Route = createFileRoute('/streams')({
  component: Streams,
})

function Streams() {
  const { t } = useI18n()
  const [streams, setStreams] = useState<StreamEntry[]>([])
  const { certs, dnsProviders, refreshCerts } = useCertData()
  const [loadError, setLoadError] = useState('')
  const [open, setOpen] = useState(false)
  const [addName, setAddName] = useState('')
  const [addListenPort, setAddListenPort] = useState('')
  const [addTargetAddr, setAddTargetAddr] = useState('')
  const [addTargetPort, setAddTargetPort] = useState('')
  const [addProtocol, setAddProtocol] = useState('tcp')
  const [addTlsEnabled, setAddTlsEnabled] = useState(false)
  const [addTlsMode, setAddTlsMode] = useState('termination')
  const [addCertMode, setAddCertMode] = useState<StreamCertMode>('issue')
  const [addCertDomain, setAddCertDomain] = useState('')
  const [addSelectedCertDomain, setAddSelectedCertDomain] = useState('')
  const [addSelectedDnsProviderId, setAddSelectedDnsProviderId] = useState(0)
  const [addSubmitting, setAddSubmitting] = useState(false)
  const [addMessage, setAddMessage] = useState('')
  const [editTarget, setEditTarget] = useState<StreamEntry | null>(null)
  const [editListenPort, setEditListenPort] = useState('')
  const [editTargetAddr, setEditTargetAddr] = useState('')
  const [editTargetPort, setEditTargetPort] = useState('')
  const [editProtocol, setEditProtocol] = useState('tcp')
  const [editTlsEnabled, setEditTlsEnabled] = useState(false)
  const [editTlsMode, setEditTlsMode] = useState('termination')
  const [editCertMode, setEditCertMode] = useState<StreamCertMode>('issue')
  const [editCertDomain, setEditCertDomain] = useState('')
  const [editSelectedCertDomain, setEditSelectedCertDomain] = useState('')
  const [editSelectedDnsProviderId, setEditSelectedDnsProviderId] = useState(0)
  const [editSubmitting, setEditSubmitting] = useState(false)
  const [editMessage, setEditMessage] = useState('')
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null)

  async function fetchStreams() {
    try {
      const data = await getStreams()
      setStreams(data.items || [])
      setLoadError('')
    } catch (err: any) {
      setLoadError(err.message)
    }
  }

  useEffect(() => {
    fetchStreams()
  }, [])


  function resetAddForm() {
    setAddName(''); setAddListenPort(''); setAddTargetAddr(''); setAddTargetPort('')
    setAddProtocol('tcp'); setAddTlsEnabled(false); setAddTlsMode('termination')
    setAddCertMode('issue'); setAddCertDomain(''); setAddSelectedCertDomain('')
    setAddMessage('')
  }

  async function handleAdd() {
    if (!addName.trim()) { toast.error(t('streams.nameRequired')); return }
    if (!/^[a-zA-Z0-9._-]+$/.test(addName.trim())) { toast.error(t('streams.nameFormat')); return }
    const lp = parseInt(addListenPort)
    if (!lp || lp < 1 || lp > 65535) { toast.error(t('streams.listenPortInvalid')); return }
    if (!addTargetAddr.trim()) { toast.error(t('streams.targetAddrRequired')); return }
    const tp = parseInt(addTargetPort)
    if (!tp || tp < 1 || tp > 65535) { toast.error(t('streams.targetPortInvalid')); return }

    if (addTlsEnabled && addTlsMode === 'termination') {
      if (addCertMode === 'issue' || addCertMode === 'dns-01') {
        if (!addCertDomain.trim()) { toast.error(t('streams.enterIssueDomain')); return }
        if (!addCertDomain.includes('.')) { toast.error(t('streams.domainFormatError')); return }
        if (addCertMode === 'dns-01' && !addSelectedDnsProviderId) { toast.error(t('certs.dnsProviderRequired')); return }
      } else {
        if (!addSelectedCertDomain) { toast.error(t('streams.selectCert')); return }
        const cert = certs.find(c => c.domain === addSelectedCertDomain)
        if (!cert || !cert.key_path) { toast.error(t('streams.certNoKey')); return }
      }
    }

    setAddSubmitting(true)
    setAddMessage('')

    try {
      let certPath: string | null = null
      let keyPath: string | null = null

      if (addTlsEnabled && addTlsMode === 'termination') {
        if (addCertMode === 'issue') {
          await addStream({
            name: addName.trim(),
            listen_port: lp,
            target_addr: addTargetAddr.trim(),
            target_port: tp,
            protocol: addProtocol,
            tls_enabled: false,
            tls_mode: 'passthrough',
            cert_path: null,
            key_path: null,
            enabled: true,
          })

          setAddMessage(t('streams.issuingCert'))
          await issueCert(addCertDomain.trim())
          const result = await waitForCert(addCertDomain.trim())
          if (result === 'success') {
            const cert = (await getCerts()).items?.find(c => c.domain === addCertDomain.trim())
            if (cert && cert.key_path) {
              certPath = cert.cert_path
              keyPath = cert.key_path
            } else {
              await deleteStream(addName.trim())
              toast.error(t('streams.certIssueSuccessButNotFound'))
              fetchStreams()
              setAddSubmitting(false)
              return
            }
            await updateStream(addName.trim(), {
              name: addName.trim(),
              listen_port: lp,
              target_addr: addTargetAddr.trim(),
              target_port: tp,
              protocol: addProtocol,
              tls_enabled: true,
              tls_mode: addTlsMode,
              cert_path: certPath,
              key_path: keyPath,
              enabled: true,
            })
            setAddMessage(t('streams.certIssueSuccess'))
          } else {
            await deleteStream(addName.trim())
            toast.error(t('streams.certIssueFailed'))
            fetchStreams()
            setAddSubmitting(false)
            return
          }
        } else if (addCertMode === 'dns-01') {
          await addStream({
            name: addName.trim(),
            listen_port: lp,
            target_addr: addTargetAddr.trim(),
            target_port: tp,
            protocol: addProtocol,
            tls_enabled: false,
            tls_mode: 'passthrough',
            cert_path: null,
            key_path: null,
            enabled: true,
          })

          setAddMessage(t('streams.issuingCert'))
          await issueCertDns(addCertDomain.trim(), addSelectedDnsProviderId)
          const result = await waitForCert(addCertDomain.trim())
          if (result === 'success') {
            const cert = (await getCerts()).items?.find(c => c.domain === addCertDomain.trim())
            if (cert && cert.key_path) {
              certPath = cert.cert_path
              keyPath = cert.key_path
            } else {
              await deleteStream(addName.trim())
              toast.error(t('streams.certIssueSuccessButNotFound'))
              fetchStreams()
              setAddSubmitting(false)
              return
            }
            await updateStream(addName.trim(), {
              name: addName.trim(),
              listen_port: lp,
              target_addr: addTargetAddr.trim(),
              target_port: tp,
              protocol: addProtocol,
              tls_enabled: true,
              tls_mode: addTlsMode,
              cert_path: certPath,
              key_path: keyPath,
              enabled: true,
            })
            setAddMessage(t('streams.certIssueSuccess'))
          } else {
            await deleteStream(addName.trim())
            toast.error(t('streams.certIssueFailed'))
            fetchStreams()
            setAddSubmitting(false)
            return
          }
        } else {
          const cert = certs.find(c => c.domain === addSelectedCertDomain)!
          certPath = cert.cert_path
          keyPath = cert.key_path
          await addStream({
            name: addName.trim(),
            listen_port: lp,
            target_addr: addTargetAddr.trim(),
            target_port: tp,
            protocol: addProtocol,
            tls_enabled: true,
            tls_mode: addTlsMode,
            cert_path: certPath,
            key_path: keyPath,
            enabled: true,
          })
        }
      } else {
        await addStream({
          name: addName.trim(),
          listen_port: lp,
          target_addr: addTargetAddr.trim(),
          target_port: tp,
          protocol: addProtocol,
          tls_enabled: addTlsEnabled,
          tls_mode: addTlsEnabled ? addTlsMode : 'passthrough',
          cert_path: null,
          key_path: null,
          enabled: true,
        })
      }

      setOpen(false)
      resetAddForm()
      fetchStreams()
      refreshCerts()
    } catch (err: any) {
      setAddMessage(err.message)
    }
    setAddSubmitting(false)
  }

  function openEdit(s: StreamEntry) {
    setEditTarget({ ...s })
    setEditListenPort(String(s.listen_port))
    setEditTargetAddr(s.target_addr)
    setEditTargetPort(String(s.target_port))
    setEditProtocol(s.protocol)
    setEditTlsEnabled(s.tls_enabled)
    setEditTlsMode(s.tls_mode || 'termination')
    setEditCertMode(s.tls_enabled ? (s.cert_path ? 'existing' : 'none') : 'existing')
    setEditCertDomain('')
    setEditSelectedCertDomain('')
    setEditMessage('')
  }

  async function handleEdit() {
    if (!editTarget) return
    const lp = parseInt(editListenPort)
    if (!lp || lp < 1 || lp > 65535) { toast.error(t('streams.listenPortInvalid')); return }
    if (!editTargetAddr.trim()) { toast.error(t('streams.targetAddrRequired')); return }
    const tp = parseInt(editTargetPort)
    if (!tp || tp < 1 || tp > 65535) { toast.error(t('streams.targetPortInvalid')); return }

    if (editTlsEnabled && editTlsMode === 'termination') {
      if (editCertMode === 'none') {
        toast.error(t('certSelector.selectCertMethod'))
        return
      }
      if (editCertMode === 'issue' || editCertMode === 'dns-01') {
        if (!editCertDomain.trim()) { toast.error(t('streams.enterIssueDomain')); return }
        if (!editCertDomain.includes('.')) { toast.error(t('streams.domainFormatError')); return }
        if (editCertMode === 'dns-01' && !editSelectedDnsProviderId) { toast.error(t('certs.dnsProviderRequired')); return }
      } else {
        if (!editSelectedCertDomain) { toast.error(t('streams.selectCert')); return }
        const cert = certs.find(c => c.domain === editSelectedCertDomain)
        if (!cert || !cert.key_path) { toast.error(t('streams.certNoKey')); return }
      }
    }

    setEditSubmitting(true)
    setEditMessage('')

    try {
      let certPath: string | null = null
      let keyPath: string | null = null

      if (editTlsEnabled && editTlsMode === 'termination') {
        if (editCertMode === 'issue') {
          setEditMessage(t('streams.issuingCert'))
          await issueCert(editCertDomain.trim())
          const result = await waitForCert(editCertDomain.trim())
          if (result === 'success') {
            const cert = (await getCerts()).items?.find(c => c.domain === editCertDomain.trim())
            if (cert && cert.key_path) {
              certPath = cert.cert_path
              keyPath = cert.key_path
            } else {
              toast.error(t('streams.certIssueSuccessButNotFound'))
              setEditSubmitting(false)
              setEditMessage('')
              return
            }
          } else {
            toast.error(t('streams.certIssueFailed'))
            setEditSubmitting(false)
            setEditMessage('')
            return
          }
        } else if (editCertMode === 'dns-01') {
          setEditMessage(t('streams.issuingCert'))
          await issueCertDns(editCertDomain.trim(), editSelectedDnsProviderId)
          const result = await waitForCert(editCertDomain.trim())
          if (result === 'success') {
            const cert = (await getCerts()).items?.find(c => c.domain === editCertDomain.trim())
            if (cert && cert.key_path) {
              certPath = cert.cert_path
              keyPath = cert.key_path
            } else {
              toast.error(t('streams.certIssueSuccessButNotFound'))
              setEditSubmitting(false)
              setEditMessage('')
              return
            }
          } else {
            toast.error(t('streams.certIssueFailed'))
            setEditSubmitting(false)
            setEditMessage('')
            return
          }
        } else {
          const cert = certs.find(c => c.domain === editSelectedCertDomain)!
          certPath = cert.cert_path
          keyPath = cert.key_path
        }
      }

      const updated: StreamEntry = {
        name: editTarget.name,
        listen_port: lp,
        target_addr: editTargetAddr.trim(),
        target_port: tp,
        protocol: editProtocol,
        tls_enabled: editTlsEnabled,
        tls_mode: editTlsEnabled ? editTlsMode : 'passthrough',
        cert_path: certPath,
        key_path: keyPath,
        enabled: editTarget.enabled,
      }
      await updateStream(editTarget.name, updated)
      setEditTarget(null)
      fetchStreams()
      refreshCerts()
    } catch (err: any) {
      setEditMessage(err.message)
    }
    setEditSubmitting(false)
  }

  async function handleDelete(name: string) {
    try {
      await deleteStream(name)
      setDeleteTarget(null)
      fetchStreams()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  async function handleToggle(s: StreamEntry) {
    try {
      await updateStream(s.name, { ...s, enabled: !s.enabled })
      fetchStreams()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-sm font-medium">{t('streams.title')}</h1>
        <button onClick={() => setOpen(true)}
          className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90">
          {t('streams.addStream')}
        </button>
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
            <th className="pb-2 px-2 pl-6 font-medium">{t('streams.name')}</th>
            <th className="pb-2 px-2 font-medium">{t('streams.listenPort')}</th>
            <th className="pb-2 px-2 font-medium">{t('streams.targetAddr')}</th>
            <th className="pb-2 px-2 font-medium">{t('streams.protocol')}</th>
            <th className="pb-2 px-2 font-medium">TLS</th>
            <th className="pb-2 px-2 font-medium">{t('streams.status')}</th>
            <th className="pb-2 px-2"></th>
          </tr>
        </thead>
        <tbody>
          {streams.map(s => (
            <tr key={s.name} className="border-b last:border-0">
              <td className="py-3 px-2 font-medium">
                <div className="flex items-center gap-2">
                  <StatusDot active={s.enabled} />
                  {s.name}
                </div>
              </td>
              <td className="py-3 px-2 font-mono text-xs whitespace-nowrap">:{s.listen_port}</td>
              <td className="py-3 px-2 font-mono text-xs whitespace-nowrap">{s.target_addr}:{s.target_port}</td>
              <td className="py-3 px-2">
                <span className={`text-xs px-2 py-0.5 rounded-full whitespace-nowrap ${s.protocol === 'udp' ? 'bg-orange-100 text-orange-700' : 'bg-blue-100 text-blue-700'}`}>
                  {s.protocol.toUpperCase()}
                </span>
              </td>
              <td className="py-3 px-2">
                {s.tls_enabled ? (
                  <span className="text-xs px-2 py-0.5 rounded-full bg-green-100 text-green-700 whitespace-nowrap">
                    {s.tls_mode === 'passthrough' ? t('streams.tlsPassthrough') : t('streams.tlsTermination')}
                  </span>
                ) : (
                  <span className="text-xs text-muted-foreground">—</span>
                )}
              </td>
              <td className="py-3 px-2">
                <span className={`text-xs px-2 py-0.5 rounded-full whitespace-nowrap ${s.enabled ? 'bg-blue-100 text-blue-700' : 'bg-gray-100 text-gray-500'}`}>
                  {s.enabled ? t('hosts.running') : t('hosts.stopped')}
                </span>
              </td>
              <td className="py-3 px-2 text-right space-x-3 whitespace-nowrap">
                <button onClick={() => handleToggle(s)} className="text-xs text-muted-foreground hover:underline">
                  {s.enabled ? t('hosts.disable') : t('hosts.enable')}
                </button>
                <button onClick={() => openEdit(s)} className="text-xs text-muted-foreground hover:underline">{t('common.edit')}</button>
                <button onClick={() => setDeleteTarget(s.name)} className="text-xs text-destructive hover:underline">{t('common.delete')}</button>
              </td>
            </tr>
          ))}
          {streams.length === 0 && (
            <tr><td colSpan={7} className="py-8 text-center text-muted-foreground">{t('streams.noRules')}</td></tr>
          )}
        </tbody>
      </table>
      </div>

      {open && (
        <TabbedFormDialog
          title={t('streams.addStreamTitle')}
          submitting={addSubmitting}
          message={addMessage}
          onSubmit={handleAdd}
          onCancel={() => { setOpen(false); resetAddForm() }}
          tabs={[
            {
              key: 'basic',
              label: t('streams.basic'),
              content: (
                <>
                  <div>
                    <label className="text-xs text-muted-foreground">{t('streams.name')}</label>
                    <input value={addName} onChange={e => setAddName(e.target.value)}
                      placeholder="mysql-forward" disabled={addSubmitting}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                  </div>
                  <div>
                    <label className="text-xs text-muted-foreground">{t('streams.listenPort')}</label>
                    <input type="number" value={addListenPort} onChange={e => setAddListenPort(e.target.value)}
                      placeholder="3306" min={1} max={65535} disabled={addSubmitting}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                  </div>
                  <div className="flex gap-2">
                    <div className="flex-1">
                      <label className="text-xs text-muted-foreground">{t('streams.targetAddr')}</label>
                      <input value={addTargetAddr} onChange={e => setAddTargetAddr(e.target.value)}
                        placeholder="10.0.0.5" disabled={addSubmitting}
                        className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                    </div>
                    <div className="w-28">
                      <label className="text-xs text-muted-foreground">{t('streams.targetPort')}</label>
                      <input type="number" value={addTargetPort} onChange={e => setAddTargetPort(e.target.value)}
                        placeholder="3306" min={1} max={65535} disabled={addSubmitting}
                        className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                    </div>
                  </div>
                  <div>
                    <label className="text-xs text-muted-foreground">{t('streams.protocol')}</label>
                    <select value={addProtocol} onChange={e => setAddProtocol(e.target.value)} disabled={addSubmitting}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
                      <option value="tcp">TCP</option>
                      <option value="udp">UDP</option>
                    </select>
                  </div>
                </>
              ),
            },
            {
              key: 'tls',
              label: 'TLS',
              content: (
                <>
                  <div className="flex items-center gap-2">
                    <input type="checkbox" id="add-tls" checked={addTlsEnabled} onChange={e => setAddTlsEnabled(e.target.checked)} disabled={addSubmitting} />
                    <label htmlFor="add-tls" className="text-sm">{t('streams.enableTls')}</label>
                  </div>
                  {addTlsEnabled && (
                    <div className="space-y-3 pl-4 border-l-2 border-border">
                      <div>
                        <label className="text-xs text-muted-foreground">{t('streams.tlsMode')}</label>
                        <select value={addTlsMode} onChange={e => setAddTlsMode(e.target.value)} disabled={addSubmitting}
                          className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
                          <option value="termination">{t('streams.tlsTerminationOption')}</option>
                          <option value="passthrough">{t('streams.tlsPassthroughOption')}</option>
                        </select>
                      </div>
                      <StreamCertSelector
                        tlsEnabled={addTlsEnabled}
                        tlsMode={addTlsMode}
                        certMode={addCertMode}
                        onCertModeChange={setAddCertMode}
                        certDomain={addCertDomain}
                        onCertDomainChange={setAddCertDomain}
                        selectedCertDomain={addSelectedCertDomain}
                        onSelectedCertDomainChange={setAddSelectedCertDomain}
                        selectedDnsProviderId={addSelectedDnsProviderId}
                        onSelectedDnsProviderIdChange={setAddSelectedDnsProviderId}
                        dnsProviders={dnsProviders}
                        certs={certs}
                        disabled={addSubmitting}
                      />
                    </div>
                  )}
                </>
              ),
            },
          ]}
        />
      )}

      {editTarget && (
        <TabbedFormDialog
          title={t('streams.editTitle', { name: editTarget.name })}
          submitting={editSubmitting}
          message={editMessage}
          submitLabel={t('streams.save')}
          submittingLabel={t('streams.processing')}
          onSubmit={handleEdit}
          onCancel={() => setEditTarget(null)}
          tabs={[
            {
              key: 'basic',
              label: t('streams.basic'),
              content: (
                <>
                  <div>
                    <label className="text-xs text-muted-foreground">{t('streams.listenPort')}</label>
                    <input type="number" value={editListenPort} onChange={e => setEditListenPort(e.target.value)}
                      min={1} max={65535} disabled={editSubmitting}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                  </div>
                  <div className="flex gap-2">
                    <div className="flex-1">
                      <label className="text-xs text-muted-foreground">{t('streams.targetAddr')}</label>
                      <input value={editTargetAddr} onChange={e => setEditTargetAddr(e.target.value)}
                        disabled={editSubmitting}
                        className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                    </div>
                    <div className="w-28">
                      <label className="text-xs text-muted-foreground">{t('streams.targetPort')}</label>
                      <input type="number" value={editTargetPort} onChange={e => setEditTargetPort(e.target.value)}
                        min={1} max={65535} disabled={editSubmitting}
                        className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
                    </div>
                  </div>
                  <div>
                    <label className="text-xs text-muted-foreground">{t('streams.protocol')}</label>
                    <select value={editProtocol} onChange={e => setEditProtocol(e.target.value)} disabled={editSubmitting}
                      className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
                      <option value="tcp">TCP</option>
                      <option value="udp">UDP</option>
                    </select>
                  </div>
                </>
              ),
            },
            {
              key: 'tls',
              label: 'TLS',
              content: (
                <>
                  <div className="flex items-center gap-2">
                    <input type="checkbox" id="edit-tls" checked={editTlsEnabled} onChange={e => {
                      const newVal = e.target.checked
                      if (newVal && !editTlsEnabled) setEditCertMode('none')
                      if (!newVal && editTlsEnabled) setEditCertMode('existing')
                      setEditTlsEnabled(newVal)
                    }} disabled={editSubmitting} />
                    <label htmlFor="edit-tls" className="text-sm">{t('streams.enableTls')}</label>
                  </div>
                  {editTlsEnabled && (
                    <div className="space-y-3 pl-4 border-l-2 border-border">
                      <div>
                        <label className="text-xs text-muted-foreground">{t('streams.tlsMode')}</label>
                        <select value={editTlsMode} onChange={e => setEditTlsMode(e.target.value)} disabled={editSubmitting}
                          className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
                          <option value="termination">{t('streams.tlsTerminationOption')}</option>
                          <option value="passthrough">{t('streams.tlsPassthroughOption')}</option>
                        </select>
                      </div>
                      <StreamCertSelector
                        tlsEnabled={editTlsEnabled}
                        tlsMode={editTlsMode}
                        certMode={editCertMode}
                        onCertModeChange={setEditCertMode}
                        certDomain={editCertDomain}
                        onCertDomainChange={setEditCertDomain}
                        selectedCertDomain={editSelectedCertDomain}
                        onSelectedCertDomainChange={setEditSelectedCertDomain}
                        selectedDnsProviderId={editSelectedDnsProviderId}
                        onSelectedDnsProviderIdChange={setEditSelectedDnsProviderId}
                        dnsProviders={dnsProviders}
                        certs={certs}
                        disabled={editSubmitting}
                      />
                    </div>
                  )}
                </>
              ),
            },
          ]}
        />
      )}

      {deleteTarget && (
        <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
          <div className="bg-background rounded-lg p-6 w-full max-w-sm space-y-4 shadow-lg">
            <h2 className="text-base font-medium">{t('streams.confirmDelete')}</h2>
            <p className="text-sm text-muted-foreground">{t('streams.confirmDeleteMsg', { name: deleteTarget })}</p>
            <div className="flex items-center gap-2 justify-end">
              <button onClick={() => setDeleteTarget(null)}
                className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent">{t('common.cancel')}</button>
              <button onClick={() => handleDelete(deleteTarget)}
                className="px-3 py-1.5 text-sm rounded-md bg-destructive text-destructive-foreground hover:bg-destructive/90">{t('streams.confirmDeleteBtn')}</button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
