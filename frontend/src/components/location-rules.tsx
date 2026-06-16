import { useState, useEffect, useCallback } from 'react'
import { getLocationRules, createLocationRule, updateLocationRule, deleteLocationRule } from '@/lib/api'
import type { LocationRule, CreateLocationRuleReq } from '@/lib/api'
import { useI18n } from '@/i18n'

interface LocationRulesProps {
  domain: string
  disabled?: boolean
}

const emptyRule = (): CreateLocationRuleReq => ({
  path_pattern: '',
  match_type: 'prefix',
  action: 'redirect',
  redirect_url: '',
  redirect_status: 301,
  upstream: '',
  rewrite_pattern: '',
  rewrite_replacement: '',
  enabled: true,
  priority: 0,
  cache_enabled: null,
  cache_ttl_seconds: null,
})

/** 草稿规则：id 为负数表示尚未持久化 */
interface DraftRule extends LocationRule {
  _draft: true
}

function isDraft(rule: LocationRule | DraftRule): rule is DraftRule {
  return '_draft' in rule && (rule as DraftRule)._draft === true
}

let draftSeq = -1
function nextDraftId() { return draftSeq-- }

/** 编辑表单组件 */
function EditForm({ form, setForm, saving, disabled, error, onSave, onCancel, t, standalone, editFormBg }: {
  form: CreateLocationRuleReq
  setForm: React.Dispatch<React.SetStateAction<CreateLocationRuleReq>>
  saving: boolean
  disabled?: boolean
  error: string
  onSave: () => void
  onCancel: () => void
  t: (key: string) => string
  standalone?: boolean // 新增模式：完整边框
  editFormBg?: string // 编辑表单背景色（继承草稿/禁用颜色）
}) {
  return (
    <div className={`space-y-2.5 p-3 ${editFormBg || 'bg-muted/30'} ${standalone ? 'rounded-md border' : 'rounded-b-md border-x border-b'}`}>
      <div className="grid grid-cols-2 gap-2.5">
        <div>
          <label className="text-xs text-muted-foreground">{t('locationRules.pathPattern')}</label>
          <input value={form.path_pattern} onChange={e => setForm({ ...form, path_pattern: e.target.value })}
            placeholder="/.well-known/caldav" disabled={disabled || saving}
            className="mt-1 w-full px-2.5 py-1.5 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
        </div>
        <div>
          <label className="text-xs text-muted-foreground">{t('locationRules.matchType')}</label>
          <select value={form.match_type} onChange={e => setForm({ ...form, match_type: e.target.value as 'prefix' | 'exact' })}
            disabled={disabled || saving}
            className="mt-1 w-full px-2.5 py-1.5 text-sm border rounded-md bg-background outline-none disabled:opacity-50">
            <option value="prefix">{t('locationRules.matchPrefix')}</option>
            <option value="exact">{t('locationRules.matchExact')}</option>
          </select>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-2.5">
        <div>
          <label className="text-xs text-muted-foreground">{t('locationRules.action')}</label>
          <select value={form.action} onChange={e => setForm({ ...form, action: e.target.value as 'redirect' | 'proxy' | 'rewrite' | 'inherit' })}
            disabled={disabled || saving}
            className="mt-1 w-full px-2.5 py-1.5 text-sm border rounded-md bg-background outline-none disabled:opacity-50">
            <option value="redirect">{t('locationRules.actionRedirect')}</option>
            <option value="proxy">{t('locationRules.actionProxy')}</option>
            <option value="rewrite">{t('locationRules.actionRewrite')}</option>
            <option value="inherit">{t('locationRules.actionInherit')}</option>
          </select>
        </div>
        <div>
          <label className="text-xs text-muted-foreground">{t('locationRules.priority')}</label>
          <input type="number" value={form.priority} onChange={e => setForm({ ...form, priority: parseInt(e.target.value) || 0 })}
            disabled={disabled || saving}
            className="mt-1 w-full px-2.5 py-1.5 text-sm border rounded-md bg-background outline-none disabled:opacity-50" />
        </div>
      </div>

      {form.action === 'redirect' && (
        <div className="grid grid-cols-2 gap-2.5">
          <div>
            <label className="text-xs text-muted-foreground">{t('locationRules.redirectUrl')}</label>
            <input value={form.redirect_url || ''} onChange={e => setForm({ ...form, redirect_url: e.target.value })}
              placeholder="$scheme://$host/remote.php/dav" disabled={disabled || saving}
              className="mt-1 w-full px-2.5 py-1.5 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
            <p className="text-[10px] text-muted-foreground mt-0.5">{t('locationRules.redirectUrlHint')}</p>
          </div>
          <div>
            <label className="text-xs text-muted-foreground">{t('locationRules.redirectStatus')}</label>
            <select value={form.redirect_status} onChange={e => setForm({ ...form, redirect_status: parseInt(e.target.value) })}
              disabled={disabled || saving}
              className="mt-1 w-full px-2.5 py-1.5 text-sm border rounded-md bg-background outline-none disabled:opacity-50">
              <option value={301}>301</option>
              <option value={302}>302</option>
              <option value={307}>307</option>
              <option value={308}>308</option>
            </select>
          </div>
        </div>
      )}

      {form.action === 'proxy' && (
        <div>
          <label className="text-xs text-muted-foreground">{t('locationRules.proxyUpstream')}</label>
          <input value={form.upstream || ''} onChange={e => setForm({ ...form, upstream: e.target.value })}
            placeholder="http://127.0.0.1:8081" disabled={disabled || saving}
            className="mt-1 w-full px-2.5 py-1.5 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring disabled:opacity-50" />
        </div>
      )}

      {form.action === 'rewrite' && (
        <div className="grid grid-cols-2 gap-2.5">
          <div>
            <label className="text-xs text-muted-foreground">{t('locationRules.rewritePattern')}</label>
            <input value={form.rewrite_pattern || ''} onChange={e => setForm({ ...form, rewrite_pattern: e.target.value })}
              placeholder="^/api/(.*)" disabled={disabled || saving}
              className="mt-1 w-full px-2.5 py-1.5 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono disabled:opacity-50" />
          </div>
          <div>
            <label className="text-xs text-muted-foreground">{t('locationRules.rewriteReplacement')}</label>
            <input value={form.rewrite_replacement || ''} onChange={e => setForm({ ...form, rewrite_replacement: e.target.value })}
              placeholder="/v2/$1" disabled={disabled || saving}
              className="mt-1 w-full px-2.5 py-1.5 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring font-mono disabled:opacity-50" />
          </div>
        </div>
      )}

      {/* 路径级缓存覆盖 */}
      <div className="grid grid-cols-2 gap-2.5">
        <div>
          <label className="text-xs text-muted-foreground">{t('locationRules.cacheEnabled')}</label>
          <select value={form.cache_enabled === null ? '' : form.cache_enabled ? '1' : '0'}
            onChange={e => {
              const v = e.target.value
              setForm({ ...form, cache_enabled: v === '' ? null : v === '1' })
            }}
            disabled={disabled || saving}
            className="mt-1 w-full px-2.5 py-1.5 text-sm border rounded-md bg-background outline-none disabled:opacity-50">
            <option value="">{t('locationRules.cacheInherit')}</option>
            <option value="1">{t('locationRules.cacheOn')}</option>
            <option value="0">{t('locationRules.cacheOff')}</option>
          </select>
        </div>
        {form.cache_enabled === true && (
          <div>
            <label className="text-xs text-muted-foreground">{t('locationRules.cacheTtl')}</label>
            <input type="number" value={form.cache_ttl_seconds ?? ''} onChange={e => setForm({ ...form, cache_ttl_seconds: e.target.value ? parseInt(e.target.value) : null })}
              placeholder="86400" disabled={disabled || saving}
              className="mt-1 w-full px-2.5 py-1.5 text-sm border rounded-md bg-background outline-none disabled:opacity-50" />
          </div>
        )}
      </div>

      {error && <p className="text-xs text-destructive">{error}</p>}

      <div className="flex items-center gap-2 justify-between">
        <div className="flex items-center gap-2">
          <input type="checkbox" checked={form.enabled}
            onChange={e => setForm({ ...form, enabled: e.target.checked })} disabled={disabled || saving} />
          <span className="text-sm">{t('common.enabled')}</span>
        </div>
        <div className="flex items-center gap-2">
          <button onClick={onCancel}
            className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent">{t('common.cancel')}</button>
          <button onClick={onSave} disabled={disabled || saving}
            className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50">
            {standalone ? t('locationRules.stage') : t('common.save')}
          </button>
        </div>
      </div>
    </div>
  )
}

export function LocationRules({ domain, disabled }: LocationRulesProps) {
  const { t } = useI18n()
  const [rules, setRules] = useState<(LocationRule | DraftRule)[]>([])
  const [loading, setLoading] = useState(true)
  const [editing, setEditing] = useState<number | null>(null) // 正在编辑的规则 id，null 表示未编辑
  const [addingNew, setAddingNew] = useState(false) // 是否正在新增
  const [form, setForm] = useState<CreateLocationRuleReq>(emptyRule())
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  const loadRules = useCallback(async () => {
    try {
      const res = await getLocationRules(domain)
      setRules(res.rules || [])
    } catch {
      setRules([])
    } finally {
      setLoading(false)
    }
  }, [domain])

  useEffect(() => { loadRules() }, [loadRules])

  /** 保存表单 */
  const handleSave = async () => {
    if (editing !== null) {
      const target = rules.find(r => r.id === editing)
      if (target && isDraft(target)) {
        // 草稿：更新本地状态
        setRules(prev => prev.map(r => {
          if (r.id !== editing) return r
          return {
            ...r,
            path_pattern: form.path_pattern,
            match_type: form.match_type as 'prefix' | 'exact',
            action: form.action as 'redirect' | 'proxy' | 'rewrite' | 'inherit',
            redirect_url: form.redirect_url || null,
            redirect_status: form.redirect_status ?? 301,
            upstream: form.upstream || null,
            rewrite_pattern: form.rewrite_pattern || null,
            rewrite_replacement: form.rewrite_replacement || null,
            enabled: form.enabled ?? true,
            priority: form.priority ?? 0,
            cache_enabled: form.cache_enabled ?? null,
            cache_ttl_seconds: form.cache_ttl_seconds ?? null,
            _draft: true as const,
          }
        }))
        setEditing(null)
        setForm(emptyRule())
        return
      }
      // 已有规则：调 API 更新
      setSaving(true)
      setError('')
      try {
        await updateLocationRule(editing, domain, form)
        setEditing(null)
        setForm(emptyRule())
        await loadRules()
      } catch (e: any) {
        setError(e?.message || t('common.saveFailed'))
      } finally {
        setSaving(false)
      }
    } else {
      // 新增：以草稿形式添加到本地列表
      const draft: DraftRule = {
        id: nextDraftId(),
        domain,
        path_pattern: form.path_pattern,
        match_type: form.match_type as 'prefix' | 'exact',
        action: form.action as 'redirect' | 'proxy' | 'rewrite' | 'inherit',
        redirect_url: form.redirect_url || null,
        redirect_status: form.redirect_status ?? 301,
        upstream: form.upstream || null,
        rewrite_pattern: form.rewrite_pattern || null,
        rewrite_replacement: form.rewrite_replacement || null,
        enabled: form.enabled ?? true,
        priority: form.priority ?? 0,
        cache_enabled: form.cache_enabled ?? null,
        cache_ttl_seconds: form.cache_ttl_seconds ?? null,
        _draft: true as const,
      }
      setRules(prev => [...prev, draft])
      setEditing(null)
      setAddingNew(false)
      setForm(emptyRule())
    }
  }

  /** 提交所有草稿 */
  const handleSubmitAllDrafts = async () => {
    const drafts = rules.filter(isDraft)
    if (drafts.length === 0) return
    setSaving(true)
    setError('')
    try {
      for (const draft of drafts) {
        const req: CreateLocationRuleReq = {
          path_pattern: draft.path_pattern,
          match_type: draft.match_type,
          action: draft.action,
          redirect_url: draft.redirect_url,
          redirect_status: draft.redirect_status,
          upstream: draft.upstream,
          rewrite_pattern: draft.rewrite_pattern,
          rewrite_replacement: draft.rewrite_replacement,
          enabled: draft.enabled,
          priority: draft.priority,
          cache_enabled: draft.cache_enabled,
          cache_ttl_seconds: draft.cache_ttl_seconds,
        }
        await createLocationRule(domain, req)
      }
      const res = await getLocationRules(domain)
      setRules(res.rules || [])
    } catch (e: any) {
      setError(e?.message || t('common.saveFailed'))
    } finally {
      setSaving(false)
    }
  }

  const handleEdit = (rule: LocationRule | DraftRule) => {
    setEditing(rule.id)
    setForm({
      path_pattern: rule.path_pattern,
      match_type: rule.match_type as 'prefix' | 'exact',
      action: rule.action as 'redirect' | 'proxy' | 'rewrite' | 'inherit',
      redirect_url: rule.redirect_url || '',
      redirect_status: rule.redirect_status || 301,
      upstream: rule.upstream || '',
      rewrite_pattern: rule.rewrite_pattern || '',
      rewrite_replacement: rule.rewrite_replacement || '',
      enabled: rule.enabled,
      priority: rule.priority,
      cache_enabled: rule.cache_enabled ?? null,
      cache_ttl_seconds: rule.cache_ttl_seconds ?? null,
    })
    setError('')
  }

  const handleDelete = async (rule: LocationRule | DraftRule) => {
    if (isDraft(rule)) {
      setRules(prev => prev.filter(r => r.id !== rule.id))
      if (editing === rule.id) { setEditing(null); setForm(emptyRule()) }
      return
    }
    if (!confirm(t('locationRules.confirmDelete'))) return
    try {
      await deleteLocationRule(rule.id)
      if (editing === rule.id) { setEditing(null); setForm(emptyRule()) }
      await loadRules()
    } catch (e: any) {
      setError(e?.message || t('common.saveFailed'))
    }
  }

  const handleAdd = () => {
    setEditing(null)
    setAddingNew(true)
    setForm(emptyRule())
    setError('')
  }

  const cancelEdit = () => {
    setEditing(null)
    setAddingNew(false)
    setForm(emptyRule())
    setError('')
  }

  const actionLabel = (action: string) => {
    switch (action) {
      case 'redirect': return t('locationRules.actionRedirect')
      case 'proxy': return t('locationRules.actionProxy')
      case 'rewrite': return t('locationRules.actionRewrite')
      case 'inherit': return t('locationRules.actionInherit')
      default: return action
    }
  }

  // 按优先级排序（高优先），草稿和已保存分开
  const sortedRules = [...rules].sort((a, b) => b.priority - a.priority)
  const drafts = sortedRules.filter(isDraft)
  const saved = sortedRules.filter(r => !isDraft(r))

  /** 删除按钮 */
  const DeleteBtn = ({ rule }: { rule: LocationRule | DraftRule }) => (
    <button onClick={e => { e.stopPropagation(); handleDelete(rule) }} disabled={disabled}
      className="w-5 h-5 flex items-center justify-center rounded-full border border-destructive/40 text-destructive opacity-0 group-hover:opacity-100 transition-opacity hover:bg-destructive/10 disabled:opacity-50"
      title={t('common.delete')}>
      <svg width="10" height="10" viewBox="0 0 10 10" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round"><line x1="2" y1="5" x2="8" y2="5"/></svg>
    </button>
  )

  /** 渲染单条规则 */
  const renderRule = (rule: LocationRule | DraftRule, draft: boolean) => {
    const isEditing = editing === rule.id

    // 动作目标
    let target = ''
    if (rule.action === 'redirect' && rule.redirect_url) {
      target = `${rule.redirect_status || 301} → ${rule.redirect_url}`
    } else if (rule.action === 'proxy' && rule.upstream) {
      target = `⇢ ${rule.upstream}`
    } else if (rule.action === 'rewrite' && rule.rewrite_pattern) {
      target = `${rule.rewrite_pattern} → ${rule.rewrite_replacement || ''}`
    } else if (rule.action === 'inherit') {
      target = t('locationRules.inheritHint')
    }

    // 缓存信息
    let cacheInfo = ''
    if (rule.cache_enabled === true) {
      cacheInfo = rule.cache_ttl_seconds
        ? `Cache: ${rule.cache_ttl_seconds}s`
        : 'Cache: ON'
    } else if (rule.cache_enabled === false) {
      cacheInfo = 'Cache: OFF'
    }

    // 样式：草稿=amber虚线，禁用=灰色实线，正常=无边框
    let boxClass = 'rounded-md'
    let editFormBg = 'bg-muted/30' // 编辑表单背景色
    if (draft) {
      boxClass = 'border border-dashed border-amber-400 bg-amber-50/50 dark:bg-amber-950/20 rounded-md'
      editFormBg = 'bg-amber-50/30 dark:bg-amber-950/10'
    } else if (!rule.enabled) {
      boxClass = 'border border-gray-400 bg-gray-400/20 dark:border-gray-500 dark:bg-gray-500/20 rounded-md'
      editFormBg = 'bg-gray-400/10 dark:bg-gray-500/10'
    }
    if (isEditing) {
      boxClass = boxClass.replace('rounded-md', 'rounded-t-md rounded-b-none')
      // 正在使用的规则编辑时加虚线边框，否则顶部无边界
      if (!draft && rule.enabled) {
        boxClass = 'border border-dashed border-gray-300 dark:border-gray-600 rounded-t-md rounded-b-none'
      }
    }

    return (
      <div key={rule.id}>
        {/* 规则行 */}
        <div
          className={`group flex items-center gap-3 px-2.5 py-1.5 text-sm cursor-pointer hover:bg-muted/50 transition-colors ${boxClass}`}
          onClick={() => handleEdit(rule)}
        >
          {/* 左侧：路径信息 */}
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-1.5">
              <span className={`font-mono text-xs px-1.5 py-0.5 rounded shrink-0 ${!rule.enabled ? 'bg-gray-300 dark:bg-gray-600' : 'bg-muted'}`}>{rule.path_pattern}</span>
              <span className="text-[10px] text-muted-foreground font-mono shrink-0">{rule.match_type === 'exact' ? '=' : '~'}</span>
              <span className={`px-1.5 py-0.5 rounded text-[11px] font-medium shrink-0 ${!rule.enabled ? 'bg-gray-300 text-gray-600 dark:bg-gray-600 dark:text-gray-300' : 'bg-blue-100 text-blue-700 dark:bg-blue-900 dark:text-blue-300'}`}>
                {actionLabel(rule.action)}
              </span>
            </div>
            {target && (
              <div className="mt-0.5 text-xs text-muted-foreground font-mono truncate">
                {target}
                {cacheInfo && (
                  <span className="ml-2 px-1 py-0.5 rounded text-[10px] bg-green-100 text-green-700 dark:bg-green-900 dark:text-green-300">{cacheInfo}</span>
                )}
              </div>
            )}
          </div>
          {/* 右侧：优先级 + 删除 */}
          <div className="flex items-center gap-1.5 shrink-0">
            <span className="text-[10px] text-muted-foreground">P{rule.priority}</span>
            <DeleteBtn rule={rule} />
          </div>
        </div>

        {/* 内联编辑表单 */}
        {isEditing && (
          <EditForm
            form={form} setForm={setForm} saving={saving} disabled={disabled} error={error}
            onSave={handleSave} onCancel={cancelEdit} t={t} editFormBg={editFormBg}
          />
        )}
      </div>
    )
  }

  if (loading) return <div className="text-sm text-muted-foreground py-4">{t('common.loading')}</div>

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <span className="text-xs text-muted-foreground">{t('locationRules.hint')}</span>
        <button
          onClick={handleAdd}
          disabled={disabled}
          className="px-3 py-1 text-xs rounded-md bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
        >
          + {t('locationRules.add')}
        </button>
      </div>

      {rules.length === 0 && editing === null && !addingNew && (
        <p className="text-xs text-muted-foreground py-2">{t('locationRules.empty')}</p>
      )}

      {/* 新增规则表单（顶部展开） */}
      {addingNew && (
        <EditForm
          form={form} setForm={setForm} saving={saving} disabled={disabled} error={error}
          onSave={handleSave} onCancel={cancelEdit} t={t} standalone
        />
      )}

      {/* 草稿区域 */}
      {drafts.length > 0 && (
        <div>
          <div className="flex items-center gap-2 mb-1.5">
            <span className="px-1.5 py-0.5 rounded text-xs font-medium bg-amber-100 text-amber-700 dark:bg-amber-900 dark:text-amber-300">
              {t('locationRules.draft')}
            </span>
            <button
              onClick={handleSubmitAllDrafts}
              disabled={disabled || saving}
              className="px-2 py-0.5 text-xs rounded bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
            >
              {saving ? t('common.processing') : t('locationRules.submitAllDrafts')}
            </button>
          </div>
          <div className="space-y-1">
            {drafts.map(rule => renderRule(rule, true))}
          </div>
        </div>
      )}

      {/* 已保存规则 */}
      {saved.length > 0 && (
        <div className="space-y-1">
          {saved.map(rule => renderRule(rule, false))}
        </div>
      )}

      {/* 快捷模板 */}
      {(
        <div className="border-t pt-3 mt-3">
          <div className="flex items-center gap-2 mb-2">
            <span className="text-xs text-muted-foreground">{t('locationRules.quickTemplate')}</span>
          </div>
          <button
            onClick={() => {
              const d1: DraftRule = {
                id: nextDraftId(),
                domain,
                path_pattern: '/.well-known/caldav',
                match_type: 'exact',
                action: 'redirect',
                redirect_url: '$scheme://$host/remote.php/dav',
                redirect_status: 301,
                enabled: true,
                priority: 10,
                _draft: true,
              }
              const d2: DraftRule = {
                id: nextDraftId(),
                domain,
                path_pattern: '/.well-known/carddav',
                match_type: 'exact',
                action: 'redirect',
                redirect_url: '$scheme://$host/remote.php/dav',
                redirect_status: 301,
                enabled: true,
                priority: 10,
                _draft: true,
              }
              setRules(prev => [...prev, d1, d2])
            }}
            disabled={disabled || saving}
            className="px-3 py-1 text-xs rounded-md border hover:bg-accent disabled:opacity-50"
          >
            Nextcloud calDAV/CardDAV
          </button>
        </div>
      )}
      {error && editing === null && !addingNew && <p className="text-xs text-destructive">{error}</p>}
    </div>
  )
}
