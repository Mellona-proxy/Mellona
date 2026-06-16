import { createFileRoute } from '@tanstack/react-router'
import { useEffect, useState } from 'react'
import { toast } from 'sonner'
import {
  getNotificationChannels,
  getNotificationRules,
  getNotificationEventTypes,
  createNotificationChannel,
  updateNotificationChannel,
  deleteNotificationChannel,
  testNotificationChannel,
  createNotificationRule,
  updateNotificationRule,
  deleteNotificationRule,
  getNotificationHistory,
  retryDeadNotification,
  deleteDeadNotification,
} from '@/lib/api'
import type { NotificationChannel, NotificationRule, NotificationEventType, NotificationHistoryEntry } from '@/lib/api'
import { useI18n } from '@/i18n'
import { ACTION_LABEL_KEYS } from '@/components/audit-log-page'
import { formatTime } from '@/lib/utils'

function getEventLabel(t: (key: string) => string, eventType: string): string {
  // 1. 先查通知事件类型
  const notifKey = `notifications.event_${eventType}`
  const notifTranslated = t(notifKey)
  if (notifTranslated !== notifKey) return notifTranslated
  // 2. 再查审计动作
  const auditI18nKey = ACTION_LABEL_KEYS[eventType]
  if (auditI18nKey) return t(auditI18nKey)
  // 3. 都没找到，返回原始值
  return eventType
}

function getStatusLabel(t: (key: string) => string, status: string): string {
  const map: Record<string, string> = {
    pending: t('notifications.statusPending'),
    delivered: t('notifications.statusDelivered'),
    failed: t('notifications.statusFailed'),
    dead: t('notifications.statusDead'),
    skipped: t('notifications.statusSkipped'),
  }
  return map[status] || status
}

export const Route = createFileRoute('/notifications/')({
  component: NotificationsPage,
})

function NotificationsPage() {
  const { t } = useI18n()
  const [tab, setTab] = useState<'channels' | 'rules' | 'history' | 'dead'>('channels')
  const [channels, setChannels] = useState<NotificationChannel[]>([])
  const [rules, setRules] = useState<NotificationRule[]>([])
  const [eventTypes, setEventTypes] = useState<NotificationEventType[]>([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    loadData()
  }, [])

  async function loadData() {
    setLoading(true)
    try {
      const [ch, ru, ev] = await Promise.all([
        getNotificationChannels(),
        getNotificationRules(),
        getNotificationEventTypes(),
      ])
      setChannels(ch)
      setRules(ru)
      setEventTypes(ev)
    } catch (err: any) {
      console.error('加载通知数据失败:', err)
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="space-y-6">
      <h1 className="text-sm font-medium">{t('notifications.title')}</h1>
      <p className="text-sm text-muted-foreground mt-1.5">{t('notifications.description')}</p>

      <div className="flex gap-1 border-b">
        <button
          onClick={() => setTab('channels')}
          className={`px-4 py-2 text-sm border-b-2 transition-colors ${
            tab === 'channels'
              ? 'border-primary font-medium'
              : 'border-transparent text-muted-foreground hover:text-foreground'
          }`}
        >
          {t('notifications.channels')}
        </button>
        <button
          onClick={() => setTab('rules')}
          className={`px-4 py-2 text-sm border-b-2 transition-colors ${
            tab === 'rules'
              ? 'border-primary font-medium'
              : 'border-transparent text-muted-foreground hover:text-foreground'
          }`}
        >
          {t('notifications.rules')}
        </button>
        <button
          onClick={() => setTab('history')}
          className={`px-4 py-2 text-sm border-b-2 transition-colors ${
            tab === 'history'
              ? 'border-primary font-medium'
              : 'border-transparent text-muted-foreground hover:text-foreground'
          }`}
        >
          {t('notifications.history')}
        </button>
        <button
          onClick={() => setTab('dead')}
          className={`px-4 py-2 text-sm border-b-2 transition-colors ${
            tab === 'dead'
              ? 'border-primary font-medium'
              : 'border-transparent text-muted-foreground hover:text-foreground'
          }`}
        >
          {t('notifications.deadLetter')}
        </button>
      </div>

      {loading ? (
        <p className="text-sm text-muted-foreground">{t('common.loading')}</p>
      ) : tab === 'channels' ? (
        <ChannelsTab
          channels={channels}
          onRefresh={loadData}
        />
      ) : tab === 'rules' ? (
        <RulesTab
          rules={rules}
          channels={channels}
          eventTypes={eventTypes}
          onRefresh={loadData}
        />
      ) : tab === 'history' ? (
        <HistoryTab />
      ) : (
        <DeadLetterTab />
      )}
    </div>
  )
}

// ==================== 渠道管理 ====================

function ChannelsTab({
  channels,
  onRefresh,
}: {
  channels: NotificationChannel[]
  onRefresh: () => void
}) {
  const { t } = useI18n()
  const [showForm, setShowForm] = useState(false)
  const [editChannel, setEditChannel] = useState<NotificationChannel | null>(null)

  async function handleDelete(id: number) {
    if (!confirm(t('notifications.confirmDeleteChannel'))) return
    try {
      await deleteNotificationChannel(id)
      onRefresh()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  async function handleTest(id: number) {
    try {
      const res = await testNotificationChannel(id)
      if (res.error) {
        toast.error(t('notifications.testFailed', { error: res.error }))
      } else {
        toast.success(t('notifications.testSuccess'))
      }
    } catch (err: any) {
      toast.error(t('notifications.testFailed', { error: err.message }))
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex justify-end">
        <button
          onClick={() => { setEditChannel(null); setShowForm(true) }}
          className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90"
        >
          {t('notifications.addChannel')}
        </button>
      </div>

      {channels.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t('notifications.noChannels')}</p>
      ) : (
        <div className="border rounded-lg overflow-x-auto">
          <table className="w-full text-sm min-w-max">
            <thead className="bg-muted/50">
              <tr>
                <th className="text-left px-4 py-2 font-medium">{t('common.name')}</th>
                <th className="text-left px-4 py-2 font-medium">{t('common.type')}</th>
                <th className="text-left px-4 py-2 font-medium">{t('common.enabled')}</th>
                <th className="text-right px-4 py-2 font-medium">{t('common.action')}</th>
              </tr>
            </thead>
            <tbody>
              {channels.map(ch => (
                <tr key={ch.id} className="border-t hover:bg-muted/30">
                  <td className="px-4 py-2">{ch.name}</td>
                  <td className="px-4 py-2">
                    <span className={`text-xs px-2 py-0.5 rounded-full ${
                      ch.channel_type === 'email'
                        ? 'bg-blue-100 text-blue-700'
                        : 'bg-purple-100 text-purple-700'
                    }`}>
                      {ch.channel_type === 'email' ? t('notifications.email') : t('notifications.webhook')}
                    </span>
                  </td>
                  <td className="px-4 py-2">
                    <span className={`text-xs ${ch.enabled ? 'text-emerald-600' : 'text-muted-foreground'}`}>
                      {ch.enabled ? t('common.enabled') : t('common.disabled')}
                    </span>
                  </td>
                  <td className="px-4 py-2 text-right space-x-2">
                    <button
                      onClick={() => handleTest(ch.id)}
                      className="px-2 py-1 text-xs rounded border hover:bg-accent"
                    >
                      {t('notifications.test')}
                    </button>
                    <button
                      onClick={() => { setEditChannel(ch); setShowForm(true) }}
                      className="px-2 py-1 text-xs rounded border hover:bg-accent"
                    >
                      {t('common.edit')}
                    </button>
                    <button
                      onClick={() => handleDelete(ch.id)}
                      className="px-2 py-1 text-xs rounded border text-destructive hover:bg-accent"
                    >
                      {t('common.delete')}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {showForm && (
        <ChannelFormDialog
          channel={editChannel}
          onClose={() => setShowForm(false)}
          onSaved={onRefresh}
        />
      )}
    </div>
  )
}

function ChannelFormDialog({
  channel,
  onClose,
  onSaved,
}: {
  channel: NotificationChannel | null
  onClose: () => void
  onSaved: () => void
}) {
  const { t } = useI18n()
  const isEdit = !!channel

  const [name, setName] = useState(channel?.name || '')
  const [channelType, setChannelType] = useState<'email' | 'webhook'>(channel?.channel_type || 'email')
  const [enabled, setEnabled] = useState(channel?.enabled ?? true)

  // Email fields
  const [smtpHost, setSmtpHost] = useState('')
  const [smtpPort, setSmtpPort] = useState('587')
  const [smtpUser, setSmtpUser] = useState('')
  const [smtpPassword, setSmtpPassword] = useState('')
  const [smtpTls, setSmtpTls] = useState(true)
  const [fromAddr, setFromAddr] = useState('')
  const [toAddrs, setToAddrs] = useState('')

  // Webhook fields
  const [webhookUrl, setWebhookUrl] = useState('')
  const [webhookSecret, setWebhookSecret] = useState('')

  useEffect(() => {
    if (channel) {
      try {
        const cfg = JSON.parse(channel.config)
        if (channel.channel_type === 'email') {
          setChannelType(channel.channel_type)
          setSmtpHost(cfg.smtp_host || '')
          setSmtpPort(String(cfg.smtp_port || 587))
          setSmtpUser(cfg.smtp_user || '')
          setSmtpPassword(cfg.smtp_password || '')
          setSmtpTls(cfg.smtp_tls ?? true)
          setFromAddr(cfg.from_addr || '')
          setToAddrs((cfg.to_addrs || []).join(', '))
        } else {
          setChannelType(channel.channel_type)
          setWebhookUrl(cfg.url || '')
          setWebhookSecret(cfg.secret || '')
        }
      } catch { /* ignore */ }
    }
  }, [channel])

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    const config = channelType === 'email'
      ? JSON.stringify({
          smtp_host: smtpHost,
          smtp_port: parseInt(smtpPort) || 587,
          smtp_user: smtpUser,
          smtp_password: smtpPassword,
          smtp_tls: smtpTls,
          from_addr: fromAddr,
          to_addrs: toAddrs.split(',').map(s => s.trim()).filter(Boolean),
        })
      : JSON.stringify({
          url: webhookUrl,
          secret: webhookSecret || undefined,
        })

    try {
      if (isEdit && channel) {
        await updateNotificationChannel(channel.id, { name, channel_type: channelType, config, enabled })
      } else {
        await createNotificationChannel({ name, channel_type: channelType, config, enabled })
      }
      onSaved()
      onClose()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  return (
    <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
      <div className="bg-background rounded-lg w-full max-w-md max-h-[90vh] overflow-y-auto shadow-lg">
        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          <h2 className="text-base font-medium">{isEdit ? t('notifications.editChannel') : t('notifications.addChannel')}</h2>

          <div>
            <label className="text-xs text-muted-foreground">{t('common.name')}</label>
            <input value={name} onChange={e => setName(e.target.value)} required
              className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
          </div>

          <div>
            <label className="text-xs text-muted-foreground">{t('common.type')}</label>
            <select value={channelType} onChange={e => setChannelType(e.target.value as 'email' | 'webhook')}
              disabled={isEdit}
              className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
              <option value="email">{t('notifications.email')}</option>
              <option value="webhook">{t('notifications.webhook')}</option>
            </select>
          </div>

          <div className="flex items-center gap-2">
            <input type="checkbox" checked={enabled} onChange={e => setEnabled(e.target.checked)} id="ch-enabled" />
            <label htmlFor="ch-enabled" className="text-xs">{t('common.enabled')}</label>
          </div>

          {channelType === 'email' ? (
            <div className="space-y-3">
              <div className="grid grid-cols-3 gap-2">
                <div className="col-span-2">
                  <label className="text-xs text-muted-foreground">{t('notifications.smtpHost')}</label>
                  <input value={smtpHost} onChange={e => setSmtpHost(e.target.value)} required
                    placeholder="smtp.example.com"
                    className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
                </div>
                <div>
                  <label className="text-xs text-muted-foreground">{t('notifications.smtpPort')}</label>
                  <input type="number" value={smtpPort} onChange={e => setSmtpPort(e.target.value)}
                    className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
                </div>
              </div>
              <div>
                <label className="text-xs text-muted-foreground">{t('notifications.smtpUser')}</label>
                <input value={smtpUser} onChange={e => setSmtpUser(e.target.value)} required
                  className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
              </div>
              <div>
                <label className="text-xs text-muted-foreground">{t('notifications.smtpPassword')}</label>
                <input type="password" value={smtpPassword} onChange={e => setSmtpPassword(e.target.value)} required
                  className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
              </div>
              <div className="flex items-center gap-2">
                <input type="checkbox" checked={smtpTls} onChange={e => setSmtpTls(e.target.checked)} id="smtp-tls" />
                <label htmlFor="smtp-tls" className="text-xs">{t('notifications.useTls')}</label>
              </div>
              <div>
                <label className="text-xs text-muted-foreground">{t('notifications.fromAddr')}</label>
                <input value={fromAddr} onChange={e => setFromAddr(e.target.value)} required
                  placeholder="noreply@example.com"
                  className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
              </div>
              <div>
                <label className="text-xs text-muted-foreground">{t('notifications.toAddrs')}</label>
                <input value={toAddrs} onChange={e => setToAddrs(e.target.value)} required
                  placeholder="admin@example.com, ops@example.com"
                  className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
                <p className="text-xs text-muted-foreground mt-0.5">{t('notifications.toAddrsHint')}</p>
              </div>
            </div>
          ) : (
            <div className="space-y-3">
              <div>
                <label className="text-xs text-muted-foreground">{t('notifications.webhookUrl')}</label>
                <input value={webhookUrl} onChange={e => setWebhookUrl(e.target.value)} required
                  placeholder="https://hooks.example.com/notify"
                  className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
              </div>
              <div>
                <label className="text-xs text-muted-foreground">{t('notifications.webhookSecret')}</label>
                <input type="password" value={webhookSecret} onChange={e => setWebhookSecret(e.target.value)}
                  placeholder={t('notifications.webhookSecretPlaceholder')}
                  className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
                <p className="text-xs text-muted-foreground mt-0.5">{t('notifications.webhookSecretHint')}</p>
              </div>
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={onClose}
              className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent">
              {t('common.cancel')}
            </button>
            <button type="submit"
              className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90">
              {isEdit ? t('common.edit') : t('notifications.addChannel')}
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}

// ==================== 规则管理 ====================

function RulesTab({
  rules,
  channels,
  eventTypes,
  onRefresh,
}: {
  rules: NotificationRule[]
  channels: NotificationChannel[]
  eventTypes: NotificationEventType[]
  onRefresh: () => void
}) {
  const { t } = useI18n()
  const [showForm, setShowForm] = useState(false)

  async function handleToggle(rule: NotificationRule) {
    try {
      await updateNotificationRule(rule.id, { enabled: !rule.enabled })
      onRefresh()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  async function handleDelete(id: number) {
    if (!confirm(t('notifications.confirmDeleteRule'))) return
    try {
      await deleteNotificationRule(id)
      onRefresh()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  function getChannelName(channelId: number) {
    return channels.find(c => c.id === channelId)?.name || `#${channelId}`
  }

  return (
    <div className="space-y-4">
      <div className="flex justify-end">
        <button
          onClick={() => setShowForm(true)}
          className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90"
        >
          {t('notifications.addRule')}
        </button>
      </div>

      {rules.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t('notifications.noRules')}</p>
      ) : (
        <div className="border rounded-lg overflow-x-auto">
          <table className="w-full text-sm min-w-max">
            <thead className="bg-muted/50">
              <tr>
                <th className="text-left px-4 py-2 font-medium">{t('common.name')}</th>
                <th className="text-left px-4 py-2 font-medium">{t('notifications.eventType')}</th>
                <th className="text-left px-4 py-2 font-medium">{t('notifications.channel')}</th>
                <th className="text-left px-4 py-2 font-medium">{t('common.enabled')}</th>
                <th className="text-left px-4 py-2 font-medium">{t('notifications.debounce')}</th>
                <th className="text-right px-4 py-2 font-medium">{t('common.action')}</th>
              </tr>
            </thead>
            <tbody>
              {rules.map(rule => (
                <tr key={rule.id} className="border-t hover:bg-muted/30">
                  <td className="px-4 py-2 text-xs font-medium">{rule.name || '-'}</td>
                  <td className="px-4 py-2">
                    <span className="text-xs px-2 py-0.5 rounded-full bg-muted">
                      {getEventLabel(t, rule.event_type)}
                    </span>
                  </td>
                  <td className="px-4 py-2">{getChannelName(rule.channel_id)}</td>
                  <td className="px-4 py-2">
                    <button onClick={() => handleToggle(rule)}
                      className={`text-xs ${rule.enabled ? 'text-emerald-600' : 'text-muted-foreground'}`}>
                      {rule.enabled ? t('common.enabled') : t('common.disabled')}
                    </button>
                  </td>
                  <td className="px-4 py-2 text-xs text-muted-foreground">
                    {rule.debounce_secs > 0
                      ? t('notifications.debounceValue', { secs: rule.debounce_secs })
                      : t('notifications.noDebounce')}
                  </td>
                  <td className="px-4 py-2 text-right">
                    <button
                      onClick={() => handleDelete(rule.id)}
                      className="px-2 py-1 text-xs rounded border text-destructive hover:bg-accent"
                    >
                      {t('common.delete')}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {showForm && (
        <RuleFormDialog
          channels={channels}
          eventTypes={eventTypes}
          onClose={() => setShowForm(false)}
          onSaved={onRefresh}
        />
      )}
    </div>
  )
}

function RuleFormDialog({
  channels,
  eventTypes,
  onClose,
  onSaved,
}: {
  channels: NotificationChannel[]
  eventTypes: NotificationEventType[]
  onClose: () => void
  onSaved: () => void
}) {
  const { t } = useI18n()
  const [ruleName, setRuleName] = useState('')
  const [selectedEvents, setSelectedEvents] = useState<Set<string>>(new Set())
  const [channelId, setChannelId] = useState('')
  const [debounceSecs, setDebounceSecs] = useState('0')
  const [enabled, setEnabled] = useState(true)
  const [submitting, setSubmitting] = useState(false)

  function toggleEvent(name: string) {
    setSelectedEvents(prev => {
      const next = new Set(prev)
      if (next.has(name)) next.delete(name)
      else next.add(name)
      return next
    })
  }

  function selectAll() {
    setSelectedEvents(new Set(eventTypes.map(ev => ev.name)))
  }

  function selectNone() {
    setSelectedEvents(new Set())
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    if (selectedEvents.size === 0 || !channelId) return
    setSubmitting(true)
    try {
      const chId = parseInt(channelId)
      const deb = parseInt(debounceSecs) || 0
      // 为每个选中的事件类型创建一条规则
      for (const eventType of selectedEvents) {
        await createNotificationRule({
          name: ruleName,
          event_type: eventType,
          channel_id: chId,
          enabled,
          debounce_secs: deb,
        })
      }
      onSaved()
      onClose()
    } catch (err: any) {
      toast.error(err.message)
    } finally {
      setSubmitting(false)
    }
  }

  const enabledChannels = channels.filter(c => c.enabled)

  return (
    <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
      <div className="bg-background rounded-lg w-full max-w-md max-h-[80vh] overflow-y-auto shadow-lg">
        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          <h2 className="text-base font-medium">{t('notifications.addRule')}</h2>

          <div>
            <label className="text-xs text-muted-foreground">{t('notifications.ruleName')}</label>
            <input value={ruleName} onChange={e => setRuleName(e.target.value)} required
              placeholder={t('notifications.ruleNamePlaceholder')}
              className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
          </div>

          <div>
            <label className="text-xs text-muted-foreground">{t('notifications.channel')}</label>
            <select value={channelId} onChange={e => setChannelId(e.target.value)} required
              className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
              <option value="">-- {t('notifications.selectChannel')} --</option>
              {enabledChannels.map(ch => (
                <option key={ch.id} value={ch.id}>
                  {ch.name} ({ch.channel_type})
                </option>
              ))}
            </select>
          </div>

          <div>
            <div className="flex items-center justify-between">
              <label className="text-xs text-muted-foreground">{t('notifications.eventType')} <span className="text-red-500 text-xs">*</span></label>
              <div className="flex gap-2">
                <button type="button" onClick={selectAll} className="text-xs text-primary hover:underline">{t('notifications.selectAll')}</button>
                <button type="button" onClick={selectNone} className="text-xs text-muted-foreground hover:underline">{t('notifications.selectNone')}</button>
              </div>
            </div>
            <div className="mt-1 grid grid-cols-2 gap-1 max-h-48 overflow-y-auto border rounded-md p-2">
              {eventTypes.map(ev => (
                <label key={ev.name} className="flex items-center gap-1.5 text-xs cursor-pointer hover:bg-accent rounded px-1 py-0.5">
                  <input
                    type="checkbox"
                    checked={selectedEvents.has(ev.name)}
                    onChange={() => toggleEvent(ev.name)}
                    className="rounded"
                  />
                  {getEventLabel(t, ev.name)}
                </label>
              ))}
            </div>
          </div>

          <div>
            <label className="text-xs text-muted-foreground">{t('notifications.debounce')}</label>
            <div className="flex items-center mt-1">
              <input type="number" min={0} value={debounceSecs} onChange={e => setDebounceSecs(e.target.value)}
                className="w-32 px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
              <span className="ml-1 text-xs text-muted-foreground">{t('notifications.seconds')}</span>
            </div>
            <p className="text-xs text-muted-foreground mt-0.5">{t('notifications.debounceHint')}</p>
          </div>

          <div className="flex items-center gap-2">
            <input type="checkbox" checked={enabled} onChange={e => setEnabled(e.target.checked)} id="rule-enabled" />
            <label htmlFor="rule-enabled" className="text-xs">{t('common.enabled')}</label>
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={onClose}
              className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent">
              {t('common.cancel')}
            </button>
            <button type="submit" disabled={selectedEvents.size === 0 || !channelId || submitting}
              className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50">
              {submitting ? '...' : t('notifications.addRule')}
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}

// ==================== 通知历史 ====================

function HistoryTab() {
  const { t } = useI18n()
  const [entries, setEntries] = useState<NotificationHistoryEntry[]>([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [filterStatus, setFilterStatus] = useState('')
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    const params: Record<string, any> = { page, page_size: 20 }
    if (filterStatus) params.status = filterStatus
    getNotificationHistory(params)
      .then(res => {
        if (cancelled) return
        setEntries(res.items || [])
        setTotal(res.total)
      })
      .catch(err => {
        if (cancelled) return
        console.error('加载通知历史失败:', err)
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => { cancelled = true }
  }, [page, filterStatus])

  const totalPages = Math.ceil(total / 20)

  function statusBadge(status: string) {
    const colors: Record<string, string> = {
      pending: 'bg-yellow-100 text-yellow-700',
      delivered: 'bg-emerald-100 text-emerald-700',
      failed: 'bg-red-100 text-red-700',
      dead: 'bg-gray-100 text-gray-700',
      skipped: 'bg-blue-100 text-blue-700',
    }
    return colors[status] || 'bg-muted text-muted-foreground'
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center gap-3">
        <select
          value={filterStatus}
          onChange={e => { setFilterStatus(e.target.value); setPage(1) }}
          className="px-3 py-1.5 text-sm border rounded-md bg-background"
        >
          <option value="">{t('notifications.allStatuses')}</option>
          <option value="pending">{t('notifications.statusPending')}</option>
          <option value="delivered">{t('notifications.statusDelivered')}</option>
          <option value="failed">{t('notifications.statusFailed')}</option>
          <option value="dead">{t('notifications.statusDead')}</option>
          <option value="skipped">{t('notifications.statusSkipped')}</option>
        </select>
        <span className="text-xs text-muted-foreground">{t('notifications.totalCount', { count: total })}</span>
      </div>

      {loading ? (
        <p className="text-sm text-muted-foreground">{t('common.loading')}</p>
      ) : entries.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t('notifications.noHistory')}</p>
      ) : (
        <>
          <div className="border rounded-lg overflow-x-auto">
            <table className="w-full text-sm min-w-max">
              <thead className="bg-muted/50">
                <tr>
                  <th className="text-left px-4 py-2 font-medium">{t('notifications.eventType')}</th>
                  <th className="text-left px-4 py-2 font-medium">{t('notifications.target')}</th>
                  <th className="text-left px-4 py-2 font-medium">{t('common.status')}</th>
                  <th className="text-left px-4 py-2 font-medium">{t('notifications.attempts')}</th>
                  <th className="text-left px-4 py-2 font-medium">{t('notifications.createdAt')}</th>
                  <th className="text-left px-4 py-2 font-medium">{t('notifications.deliveredAt')}</th>
                </tr>
              </thead>
              <tbody>
                {entries.map(e => (
                  <tr key={e.id} className="border-t hover:bg-muted/30">
                    <td className="px-4 py-2">
                      <span className="text-xs px-2 py-0.5 rounded-full bg-muted">{getEventLabel(t, e.event_type)}</span>
                    </td>
                    <td className="px-4 py-2 text-xs">{e.target}</td>
                    <td className="px-4 py-2">
                      <span className={`text-xs px-2 py-0.5 rounded-full ${statusBadge(e.status)}`}>{getStatusLabel(t, e.status)}</span>
                    </td>
                    <td className="px-4 py-2 text-xs text-muted-foreground">{e.attempt_count}/{e.max_attempts}</td>
                    <td className="px-4 py-2 text-xs text-muted-foreground">{formatTime(e.created_at)}</td>
                    <td className="px-4 py-2 text-xs text-muted-foreground">{formatTime(e.delivered_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {totalPages > 1 && (
            <div className="flex items-center justify-center gap-2">
              <button
                onClick={() => setPage(p => Math.max(1, p - 1))}
                disabled={page <= 1}
                className="px-3 py-1 text-sm rounded border hover:bg-accent disabled:opacity-50"
              >{t('common.prev')}</button>
              <span className="text-xs text-muted-foreground">{page} / {totalPages}</span>
              <button
                onClick={() => setPage(p => Math.min(totalPages, p + 1))}
                disabled={page >= totalPages}
                className="px-3 py-1 text-sm rounded border hover:bg-accent disabled:opacity-50"
              >{t('common.next')}</button>
            </div>
          )}
        </>
      )}
    </div>
  )
}

// ==================== 死信管理 ====================

function DeadLetterTab() {
  const { t } = useI18n()
  const [entries, setEntries] = useState<NotificationHistoryEntry[]>([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [loading, setLoading] = useState(false)

  const [refreshKey, setRefreshKey] = useState(0)

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    getNotificationHistory({ status: 'dead', page, page_size: 20 })
      .then(res => {
        if (cancelled) return
        setEntries(res.items || [])
        setTotal(res.total)
      })
      .catch(err => {
        if (cancelled) return
        console.error('加载死信失败:', err)
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => { cancelled = true }
  }, [page, refreshKey])

  const totalPages = Math.ceil(total / 20)

  async function handleRetry(id: number) {
    try {
      await retryDeadNotification(id)
      setRefreshKey(k => k + 1)
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  async function handleDelete(id: number) {
    if (!confirm(t('notifications.confirmDeleteDead'))) return
    try {
      await deleteDeadNotification(id)
      setRefreshKey(k => k + 1)
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  return (
    <div className="space-y-4">
      <span className="text-xs text-muted-foreground">{t('notifications.deadCount', { count: total })}</span>

      {loading ? (
        <p className="text-sm text-muted-foreground">{t('common.loading')}</p>
      ) : entries.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t('notifications.noDeadLetter')}</p>
      ) : (
        <>
          <div className="border rounded-lg overflow-x-auto">
            <table className="w-full text-sm min-w-max">
              <thead className="bg-muted/50">
                <tr>
                  <th className="text-left px-4 py-2 font-medium">{t('notifications.eventType')}</th>
                  <th className="text-left px-4 py-2 font-medium">{t('notifications.target')}</th>
                  <th className="text-left px-4 py-2 font-medium">{t('notifications.lastError')}</th>
                  <th className="text-left px-4 py-2 font-medium">{t('notifications.attempts')}</th>
                  <th className="text-left px-4 py-2 font-medium">{t('notifications.createdAt')}</th>
                  <th className="text-right px-4 py-2 font-medium">{t('common.action')}</th>
                </tr>
              </thead>
              <tbody>
                {entries.map(e => (
                  <tr key={e.id} className="border-t hover:bg-muted/30">
                    <td className="px-4 py-2">
                      <span className="text-xs px-2 py-0.5 rounded-full bg-muted">{getEventLabel(t, e.event_type)}</span>
                    </td>
                    <td className="px-4 py-2 text-xs">{e.target}</td>
                    <td className="px-4 py-2 text-xs text-red-600 max-w-[200px] truncate" title={e.last_error || undefined}>{e.last_error || '-'}</td>
                    <td className="px-4 py-2 text-xs text-muted-foreground">{e.attempt_count}/{e.max_attempts}</td>
                    <td className="px-4 py-2 text-xs text-muted-foreground">{formatTime(e.created_at)}</td>
                    <td className="px-4 py-2 text-right space-x-2">
                      <button
                        onClick={() => handleRetry(e.id)}
                        className="px-2 py-1 text-xs rounded border hover:bg-accent"
                      >{t('notifications.retry')}</button>
                      <button
                        onClick={() => handleDelete(e.id)}
                        className="px-2 py-1 text-xs rounded border text-destructive hover:bg-accent"
                      >{t('common.delete')}</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {totalPages > 1 && (
            <div className="flex items-center justify-center gap-2">
              <button
                onClick={() => setPage(p => Math.max(1, p - 1))}
                disabled={page <= 1}
                className="px-3 py-1 text-sm rounded border hover:bg-accent disabled:opacity-50"
              >{t('common.prev')}</button>
              <span className="text-xs text-muted-foreground">{page} / {totalPages}</span>
              <button
                onClick={() => setPage(p => Math.min(totalPages, p + 1))}
                disabled={page >= totalPages}
                className="px-3 py-1 text-sm rounded border hover:bg-accent disabled:opacity-50"
              >{t('common.next')}</button>
            </div>
          )}
        </>
      )}
    </div>
  )
}
