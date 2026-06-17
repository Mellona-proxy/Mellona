import { useState } from 'react'
import { getSettings, updateSettings } from '@/lib/api'
import { useI18n } from '@/i18n'
import { toast } from 'sonner'

export function useAcmeEmailGuard() {
  const { t } = useI18n()
  const [dialogOpen, setDialogOpen] = useState(false)
  const [email, setEmail] = useState('')
  const [saving, setSaving] = useState(false)

  /**
   * 检查 ACME 邮箱是否已设置。
   * - 已设置 → 返回 true，调用方可继续提交
   * - 未设置 → 弹出邮箱填写弹窗，返回 false，调用方应中止提交
   */
  async function checkAcmeEmail(): Promise<boolean> {
    try {
      const settings = await getSettings()
      if (settings.acme_email && settings.acme_email.trim()) {
        return true
      }
    } catch { /* ignore */ }
    setDialogOpen(true)
    return false
  }

  async function handleConfirm(): Promise<boolean> {
    if (!email.trim() || !email.includes('@')) {
      toast.error(t('hosts.acmeEmailInvalid'))
      return false
    }
    setSaving(true)
    try {
      await updateSettings({ acme_email: email.trim() })
      setDialogOpen(false)
      setEmail('')
      setSaving(false)
      return true
    } catch (err: any) {
      toast.error(err.message)
      setSaving(false)
      return false
    }
  }

  function closeDialog() {
    setDialogOpen(false)
    setEmail('')
  }

  function AcmeEmailDialog() {
    if (!dialogOpen) return null
    return (
      <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40">
        <div className="bg-background border rounded-lg shadow-lg w-full max-w-sm mx-4 p-5 space-y-4">
          <h3 className="text-sm font-medium">{t('hosts.acmeEmailTitle')}</h3>
          <p className="text-xs text-muted-foreground">{t('hosts.acmeEmailHint')}</p>
          <input
            type="email"
            value={email}
            onChange={e => setEmail(e.target.value)}
            placeholder="user@example.com"
            className="w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono"
            autoFocus
            onKeyDown={e => { if (e.key === 'Enter') handleConfirm() }}
          />
          <div className="flex justify-end gap-2">
            <button
              onClick={closeDialog}
              className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent"
              disabled={saving}
            >{t('common.cancel')}</button>
            <button
              onClick={handleConfirm}
              className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
              disabled={saving}
            >{saving ? t('common.saving') : t('common.confirm')}</button>
          </div>
        </div>
      </div>
    )
  }

  return { checkAcmeEmail, AcmeEmailDialog }
}
