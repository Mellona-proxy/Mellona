import { createFileRoute, useNavigate } from '@tanstack/react-router'
import { useEffect, useState } from 'react'
import { getSettings, updateSettings, changePassword, exportConfig, importConfig, getVersion } from '@/lib/api'
import type { VersionInfo } from '@/lib/api'
import { useI18n, availableLangs, langLabels } from '@/i18n'
import { useContentWidth } from '@/components/content-width'
import { toast } from 'sonner'

export const Route = createFileRoute('/settings')({
  component: Settings,
})

function Settings() {
  const navigate = useNavigate()
  const { lang, setLang, t } = useI18n()
  const { contentWidth, setContentWidth } = useContentWidth()
  const [widthInput, setWidthInput] = useState(String(contentWidth || ''))
  const [acmeEmail, setAcmeEmail] = useState('')
  const [trustedProxies, setTrustedProxies] = useState('')
  const [certRenewDays, setCertRenewDays] = useState(10)
  const [apiPort, setApiPort] = useState(9000)
  const [apiPortChanged, setApiPortChanged] = useState(false)
  const [oldPassword, setOldPassword] = useState('')
  const [password, setPassword] = useState('')
  const [password2, setPassword2] = useState('')
  const [saved, setSaved] = useState(false)
  const [pwMsg, setPwMsg] = useState('')
  const [loadError, setLoadError] = useState('')
  const [versionInfo, setVersionInfo] = useState<VersionInfo | null>(null)

  useEffect(() => {
    getSettings().then(d => {
      setAcmeEmail(d.acme_email || '')
      setTrustedProxies(d.trusted_proxies || '')
      setCertRenewDays(d.cert_renew_before_days || 10)
      setApiPort(d.api_port || 9000)
    }).catch(err => setLoadError(err.message))
    getVersion().then(v => setVersionInfo(v)).catch(() => {})
  }, [])

  async function handleSave() {
    // 端口变更时先弹窗确认
    if (apiPortChanged) {
      const currentPort = window.location.port || (window.location.protocol === 'https:' ? '443' : '80')
      if (String(apiPort) !== currentPort) {
        const confirmed = window.confirm(
          t('settings.apiPortConfirm', { oldPort: currentPort, newPort: apiPort })
        )
        if (!confirmed) return
      }
    }
    try {
      await updateSettings({ acme_email: acmeEmail, trusted_proxies: trustedProxies, cert_renew_before_days: certRenewDays, api_port: apiPortChanged ? apiPort : undefined })
      setSaved(true)
      if (apiPortChanged) {
        setApiPortChanged(false)
        // 保存成功后强提醒
        window.alert(t('settings.apiPortAlert'))
      } else {
        setTimeout(() => setSaved(false), 2000)
      }
    } catch (err: any) {
      toast.error(t('settings.saveFailed', { error: err.message }))
    }
  }

  async function handleChangePassword() {
    if (!oldPassword) { setPwMsg(t('settings.enterOldPassword')); return }
    if (password.length < 6) { setPwMsg(t('settings.passwordMinLength')); return }
    if (password !== password2) { setPwMsg(t('settings.passwordMismatch')); return }
    try {
      const res = await changePassword(oldPassword, password)
      if (res.ok) {
        setPwMsg(t('settings.passwordChanged'))
        setTimeout(() => {
          localStorage.removeItem('mellona_token')
          navigate({ to: '/login' })
        }, 1500)
      } else {
        setPwMsg(res.error || t('settings.changeFailed'))
      }
    } catch (err: any) {
      setPwMsg(err.message || t('settings.changeFailed'))
    }
  }

  async function handleExport() {
    try {
      const data = await exportConfig()
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = 'mellona-config.json'
      a.click()
      URL.revokeObjectURL(url)
    } catch (err: any) {
      toast.error(t('settings.exportFailed', { error: err.message }))
    }
  }

  async function handleImport(file: File) {
    try {
      const text = await file.text()
      const data = JSON.parse(text)
      const res = await importConfig(data)
      const settingsInfo = res.settings_imported != null ? t('settings.importSettingsInfo', { count: res.settings_imported, skipped: res.settings_skipped ?? 0 }) : ''
      toast.success(t('settings.importComplete', { routes: res.routes_imported, streams: res.streams_imported, settings: settingsInfo, skipped: res.routes_skipped + res.streams_skipped }))
    } catch (err: any) {
      toast.error(t('settings.importFailed', { error: err.message }))
    }
  }

  function handleLogout() {
    localStorage.removeItem('mellona_token')
    navigate({ to: '/login' })
  }

  return (
    <div className="space-y-8">
      <h1 className="text-sm font-medium">{t('settings.title')}</h1>

      {loadError && (
        <div className="border border-destructive/50 rounded-lg p-4 text-sm text-destructive">
          {loadError}
        </div>
      )}

      <div className="space-y-3">
        <h2 className="text-sm font-medium">{t('settings.language')}</h2>
        <div>
          <select value={lang} onChange={e => setLang(e.target.value)}
            className="w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
            {availableLangs.map(l => (
              <option key={l} value={l}>{langLabels[l]}</option>
            ))}
          </select>
        </div>
      </div>

      <div className="space-y-3">
        <h2 className="text-sm font-medium">{t('settings.contentWidth')}</h2>
        <p className="text-xs text-muted-foreground">{t('settings.contentWidthDesc')}</p>
        <div className="flex items-center gap-2">
          <input type="number" min={0} max={3000} step={10}
            value={widthInput}
            onChange={e => setWidthInput(e.target.value)}
            onBlur={() => {
              const v = parseInt(widthInput, 10)
              if (isNaN(v) || v < 0) {
                setWidthInput('0')
                setContentWidth(0)
              } else {
                setContentWidth(v)
              }
            }}
            onKeyDown={e => {
              if (e.key === 'Enter') {
                (e.target as HTMLInputElement).blur()
              }
            }}
            placeholder="0"
            className="w-32 px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
          <span className="text-xs text-muted-foreground">{t('settings.px')}</span>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          {[{ label: t('settings.compact'), value: 640 }, { label: t('settings.moderate'), value: 960 }, { label: t('settings.wide'), value: 1280 }, { label: t('settings.fullWidth'), value: 0 }].map(preset => (
            <button key={preset.value} type="button"
              onClick={() => { setContentWidth(preset.value); setWidthInput(String(preset.value || '')) }}
              className={`px-2.5 py-1 text-xs rounded-md border ${contentWidth === preset.value ? 'bg-primary text-primary-foreground' : 'hover:bg-accent'}`}>
              {preset.label}
            </button>
          ))}
        </div>
      </div>

      <div className="space-y-3">
        <h2 className="text-sm font-medium">{t('settings.trustedProxies')}</h2>
        <p className="text-xs text-muted-foreground">{t('settings.trustedProxiesDesc')}</p>
        <textarea value={trustedProxies} onChange={e => setTrustedProxies(e.target.value)}
          placeholder="173.245.48.0/20, 10.0.0.1"
          rows={3}
          className="w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono" />
      </div>

      <div className="space-y-3">
        <h2 className="text-sm font-medium">{t('settings.apiPort')}</h2>
        <p className="text-xs text-muted-foreground">{t('settings.apiPortDesc')}</p>
        <div className="flex items-center gap-2">
          <input type="number" min={1} max={65535}
            value={apiPort} onChange={e => { setApiPort(Number(e.target.value)); setApiPortChanged(true) }}
            className="w-32 px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono" />
          <span className="text-xs text-muted-foreground">{t('settings.apiPortHint')}</span>
        </div>
      </div>

      <div className="space-y-3">
        <h2 className="text-sm font-medium">{t('settings.certSettings')}</h2>
        <div>
          <label className="text-xs text-muted-foreground">{t('settings.acmeEmail')}</label>
          <input value={acmeEmail} onChange={e => setAcmeEmail(e.target.value)}
            placeholder="admin@example.com"
            className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
        </div>
        <div>
          <label className="text-xs text-muted-foreground">{t('settings.certRenewBeforeDays')}</label>
          <p className="text-xs text-muted-foreground mt-0.5">{t('settings.certRenewBeforeDaysDesc')}</p>
          <input type="number" min={1} max={365}
            value={certRenewDays} onChange={e => setCertRenewDays(Number(e.target.value))}
            className="mt-1 w-32 px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
          <span className="ml-1 text-xs text-muted-foreground">{t('settings.days')}</span>
        </div>
        <button onClick={handleSave}
          className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90">
          {saved ? t('settings.saved') : t('settings.save')}
        </button>
      </div>

      <div className="border-t pt-6 space-y-3">
        <h2 className="text-sm font-medium">{t('settings.changePassword')}</h2>
        <div>
          <label className="text-xs text-muted-foreground">{t('settings.oldPassword')}</label>
          <input type="password" value={oldPassword} onChange={e => setOldPassword(e.target.value)}
            className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
        </div>
        <div>
          <label className="text-xs text-muted-foreground">{t('settings.newPassword')}</label>
          <input type="password" value={password} onChange={e => setPassword(e.target.value)}
            className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
        </div>
        <div>
          <label className="text-xs text-muted-foreground">{t('settings.confirmNewPassword')}</label>
          <input type="password" value={password2} onChange={e => setPassword2(e.target.value)}
            className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
        </div>
        {pwMsg && <p className="text-xs text-muted-foreground">{pwMsg}</p>}
        <button onClick={handleChangePassword}
          className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90">
          {t('settings.changePassword')}
        </button>
      </div>

      <div className="border-t pt-6 space-y-3">
        <h2 className="text-sm font-medium">{t('settings.dataManagement')}</h2>
        <div className="flex items-center gap-2 flex-wrap">
          <button onClick={handleExport}
            className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent">
            {t('settings.exportConfig')}
          </button>
          <label className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent cursor-pointer">
            {t('settings.importConfig')}
            <input type="file" accept=".json" className="hidden" onChange={async (e) => {
              const file = e.target.files?.[0]
              if (!file) return
              await handleImport(file)
            }} />
          </label>
          <button onClick={handleLogout}
            className="px-3 py-1.5 text-sm rounded-md border text-destructive hover:bg-accent">
            {t('settings.logout')}
          </button>
        </div>
      </div>

      {versionInfo && (
        <div className="border-t pt-6 space-y-2">
          <h2 className="text-sm font-medium">{t('settings.backendVersion')}</h2>
          <div className="text-xs text-muted-foreground space-y-1">
            <p>{t('settings.version')}{versionInfo.version}</p>
            <p>{t('settings.buildDate')}{versionInfo.build_date}</p>
            {versionInfo.git_hash && <p>Git：{versionInfo.git_hash}</p>}
            <p className="font-mono bg-muted px-2 py-1 rounded inline-block">{versionInfo.full}</p>
          </div>
        </div>
      )}

      <div className="border-t pt-6 space-y-2">
        <h2 className="text-sm font-medium">{t('settings.frontendVersion')}</h2>
        <div className="text-xs text-muted-foreground space-y-1">
          <p>{t('settings.buildDate')}{__FRONTEND_BUILD_DATE__}</p>
        </div>
      </div>
    </div>
  )
}
