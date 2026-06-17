import { createFileRoute } from '@tanstack/react-router'
import { useEffect, useState } from 'react'
import { getSettings, updateSettings } from '@/lib/api'
import { useI18n } from '@/i18n'
import { toast } from 'sonner'

export const Route = createFileRoute('/default-site')({
  component: DefaultSite,
})

function useSiteTypes(t: (key: string) => string) {
  return [
    { value: '444', label: t('defaultSite.silentDisconnect'), desc: t('defaultSite.silentDisconnectDesc') },
    { value: 'welcome', label: t('defaultSite.welcome'), desc: t('defaultSite.welcomeDesc') },
    { value: 'error', label: t('defaultSite.error'), desc: t('defaultSite.errorDesc') },
    { value: 'redirect', label: t('defaultSite.redirect'), desc: t('defaultSite.redirectDesc') },
    { value: 'custom', label: t('defaultSite.customHtml'), desc: t('defaultSite.customHtmlDesc') },
    { value: 'file', label: t('defaultSite.localFile'), desc: t('defaultSite.localFileDesc') },
  ]
}

function DefaultSite() {
  const { t } = useI18n()
  const SITE_TYPES = useSiteTypes(t)
  const [siteType, setSiteType] = useState('444')
  const [siteValue, setSiteValue] = useState('')
  const [loadError, setLoadError] = useState('')
  const [saving, setSaving] = useState(false)
  const [saved, setSaved] = useState(false)

  useEffect(() => {
    getSettings().then(d => {
      setSiteType(d.default_site_type || '444')
      setSiteValue(d.default_site_value || '')
    }).catch(err => setLoadError(err.message))
  }, [])

  function needsValue(type: string) {
    return type === 'redirect' || type === 'custom' || type === 'file'
  }

  async function handleSave() {
    if (needsValue(siteType) && !siteValue.trim()) {
      const labels: Record<string, string> = {
        redirect: t('defaultSite.targetUrl'),
        custom: t('defaultSite.customHtmlContent'),
        file: t('defaultSite.fileAbsolutePath'),
      }
      toast.error(t('defaultSite.cannotBeEmpty', { field: labels[siteType] }))
      return
    }

    setSaving(true)
    try {
      await updateSettings({ default_site_type: siteType, default_site_value: siteValue })
      setSaved(true)
      setTimeout(() => setSaved(false), 2000)
    } catch (err: any) {
      toast.error(t('defaultSite.saveFailed', { error: err.message }))
    }
    setSaving(false)
  }

  const currentType = SITE_TYPES.find(t => t.value === siteType)

  return (
    <div className="space-y-6">
      <h1 className="text-sm font-medium">{t('defaultSite.title')}</h1>
      <p className="text-sm text-muted-foreground mt-1.5">
        {t('defaultSite.description')}
      </p>

      {loadError && (
        <div className="border border-destructive/50 rounded-lg p-4 text-sm text-destructive">
          {loadError}
        </div>
      )}

      <div className="space-y-3">
        <label className="text-sm font-medium">{t('defaultSite.defaultBehavior')}</label>
        <div className="space-y-2">
          {SITE_TYPES.map(t => (
            <label key={t.value}
              className={`flex items-center gap-3 p-3 rounded-lg border cursor-pointer transition-colors ${
                siteType === t.value ? 'border-primary bg-primary/5' : 'border-border hover:bg-accent/50'
              }`}>
              <input type="radio" name="site-type" value={t.value}
                checked={siteType === t.value}
                onChange={e => { setSiteType(e.target.value); setSiteValue('') }} />
              <div>
                <div className="text-sm font-medium">{t.label}</div>
                <div className="text-xs text-muted-foreground">{t.desc}</div>
              </div>
            </label>
          ))}
        </div>
      </div>

      {needsValue(siteType) && (
        <div className="space-y-2">
          {siteType === 'redirect' && (
            <div>
              <label className="text-xs text-muted-foreground">{t('defaultSite.targetUrl')}</label>
              <input value={siteValue} onChange={e => setSiteValue(e.target.value)}
                placeholder="https://example.com"
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
              <p className="text-xs text-muted-foreground mt-1">{t('defaultSite.redirectHint')}</p>
            </div>
          )}
          {siteType === 'custom' && (
            <div>
              <label className="text-xs text-muted-foreground">{t('defaultSite.customHtmlContent')}</label>
              <textarea value={siteValue} onChange={e => setSiteValue(e.target.value)}
                rows={10}
                placeholder={t('defaultSite.htmlPlaceholder')}
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono resize-y" />
              {siteValue.trim() && (
                <div className="mt-2 border rounded-md overflow-hidden">
                  <div className="text-xs text-muted-foreground px-2 py-1 bg-muted border-b">{t('defaultSite.preview')}</div>
                  <iframe
                    srcDoc={siteValue}
                    className="w-full h-32 bg-white"
                    sandbox="allow-same-origin"
                    title={t('defaultSite.preview')}
                  />
                </div>
              )}
            </div>
          )}
          {siteType === 'file' && (
            <div>
              <label className="text-xs text-muted-foreground">{t('defaultSite.fileAbsolutePath')}</label>
              <input value={siteValue} onChange={e => setSiteValue(e.target.value)}
                placeholder="/var/www/default.html"
                className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono" />
              <p className="text-xs text-muted-foreground mt-1">
                {t('defaultSite.contentTypeHint')}
              </p>
            </div>
          )}
        </div>
      )}

      {!needsValue(siteType) && currentType && (
        <div className="p-3 rounded-lg bg-muted/50 text-sm text-muted-foreground">
          {t('defaultSite.currentBehavior')}<span className="font-medium text-foreground">{currentType.label}</span> — {currentType.desc}
        </div>
      )}

      <button onClick={handleSave} disabled={saving}
        className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50">
        {saving ? t('defaultSite.saving') : saved ? t('defaultSite.saved') : t('defaultSite.save')}
      </button>
    </div>
  )
}
