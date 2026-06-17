import { createFileRoute } from '@tanstack/react-router'
import { useEffect, useState, useCallback, useRef } from 'react'
import { toast } from 'sonner'
import {
  getRuleGroups, addRuleGroup, updateRuleGroup, deleteRuleGroup,
  getAccessRules, getBasicAuth, getRateLimits,
} from '@/lib/api'
import type { RuleGroup, RuleGroupItem, AccessRule, BasicAuthRule, RateLimitRule } from '@/lib/api'
import { useI18n } from '@/i18n'
import { StatusDot } from '@/components/status-dot'

export const Route = createFileRoute('/access-lists/rule-groups')({
  component: RuleGroupsPage,
})

const SECTION_STYLES: Record<string, {
  color: string
  bgColor: string
  borderColor: string
}> = {
  include: {
    color: 'text-emerald-700 dark:text-emerald-400',
    bgColor: 'bg-emerald-50 border-emerald-200 dark:bg-emerald-950/40 dark:border-emerald-800',
    borderColor: 'border-emerald-200 dark:border-emerald-800',
  },
  exclude: {
    color: 'text-red-700 dark:text-red-400',
    bgColor: 'bg-red-50 border-red-200 dark:bg-red-950/40 dark:border-red-800',
    borderColor: 'border-red-200 dark:border-red-800',
  },
  require: {
    color: 'text-blue-700 dark:text-blue-400',
    bgColor: 'bg-blue-50 border-blue-200 dark:bg-blue-950/40 dark:border-blue-800',
    borderColor: 'border-blue-200 dark:border-blue-800',
  },
}

const RULE_TYPE_COLORS: Record<string, { color: string }> = {
  ip_access: { color: 'bg-amber-100 text-amber-700' },
  basic_auth: { color: 'bg-purple-100 text-purple-700' },
  rate_limit: { color: 'bg-cyan-100 text-cyan-700' },
}

const SECTION_ALLOWED_TYPES: Record<string, ('ip_access' | 'basic_auth' | 'rate_limit')[]> = {
  include: ['ip_access'],
  exclude: ['ip_access', 'rate_limit'],
  require: ['ip_access', 'basic_auth', 'rate_limit'],
}

interface RuleOption {
  id: number
  label: string
  shortLabel: string
  rule_type: 'ip_access' | 'basic_auth' | 'rate_limit'
  detail: string
  ip_rule_type?: 'whitelist' | 'blacklist'
}

function RuleGroupsPage() {
  const { t } = useI18n()

  function getSectionMeta(sec: string) {
    const styles = SECTION_STYLES[sec]
    return {
      ...styles,
      label: t(`ruleGroups.${sec}.label`),
      shortDesc: t(`ruleGroups.${sec}.shortDesc`),
      longDesc: t(`ruleGroups.${sec}.longDesc`),
      example: t(`ruleGroups.${sec}.example`),
    }
  }

  const [groups, setGroups] = useState<RuleGroup[]>([])
  const [loading, setLoading] = useState(false)
  const [loadError, setLoadError] = useState('')

  const [dialogOpen, setDialogOpen] = useState(false)
  const [editId, setEditId] = useState<number | null>(null)
  const [formName, setFormName] = useState('')
  const [formDesc, setFormDesc] = useState('')
  const [formDenyAction, setFormDenyAction] = useState<'403' | '444'>('403')
  const [formEnabled, setFormEnabled] = useState(true)
  const [formItems, setFormItems] = useState<(Omit<RuleGroupItem, 'id'> & { tempId: number })[]>([])
  const [submitting, setSubmitting] = useState(false)

  const [ruleOptions, setRuleOptions] = useState<RuleOption[]>([])
  const [loadingRules, setLoadingRules] = useState(false)
  const ruleOptionsLoaded = useRef(false)

  const [expandedGroup, setExpandedGroup] = useState<number | null>(null)

  const tempIdRef = useRef(0)

  const fetchGroups = useCallback(async () => {
    setLoading(true)
    setLoadError('')
    try {
      const data = await getRuleGroups()
      setGroups(data.groups || [])
    } catch (err: any) {
      setLoadError(err.message)
    }
    setLoading(false)
  }, [])

  useEffect(() => {
    fetchGroups()
    if (!ruleOptionsLoaded.current) {
      fetchRuleOptions()
    }
  }, [fetchGroups])

  async function fetchRuleOptions() {
    if (ruleOptionsLoaded.current) return
    setLoadingRules(true)
    const opts: RuleOption[] = []
    try {
      const [accessRes, authRes, rateRes] = await Promise.all([
        getAccessRules().catch(() => ({ rules: [] as AccessRule[] })),
        getBasicAuth().catch(() => ({ rules: [] as BasicAuthRule[] })),
        getRateLimits().catch(() => ({ rules: [] as RateLimitRule[] })),
      ])
      for (const r of accessRes.rules || []) {
        const typeLabel = r.rule_type === 'whitelist' ? t('common.whitelist') : t('common.blacklist')
        const isGeo = r.source === 'geoip'
        const geoTag = isGeo && r.country_code ? ` [${r.country_code.toUpperCase()}]` : ''
        const cidrDisplay = isGeo
          ? t('ruleGroups.cidrCount', { count: r.cidr.split(',').filter((s: string) => s.trim()).length })
          : r.cidr
        opts.push({
          id: r.id,
          label: `${r.name}${geoTag}（${typeLabel} ${cidrDisplay}）`,
          shortLabel: isGeo && r.country_code ? `${r.country_code.toUpperCase()} ${r.name}` : r.name,
          rule_type: 'ip_access',
          detail: isGeo && r.country_code ? `${typeLabel} · ${r.country_code.toUpperCase()}` : `${typeLabel} · ${r.cidr}`,
          ip_rule_type: r.rule_type,
        })
      }
      for (const r of authRes.rules || []) {
        opts.push({
          id: r.id,
          label: `${r.name}（${t('ruleGroups.userLabel', { username: r.username })}）`,
          shortLabel: r.name,
          rule_type: 'basic_auth',
          detail: t('ruleGroups.userLabel', { username: r.username }),
        })
      }
      for (const r of rateRes.rules || []) {
        const scopeLabel = r.scope === 'ip' ? t('ruleGroups.ipScope') : t('ruleGroups.domainScope')
        opts.push({
          id: r.id,
          label: `${r.name}（${t('ruleGroups.scopeRpm', { scope: scopeLabel, rpm: r.requests_per_minute })}）`,
          shortLabel: r.name,
          rule_type: 'rate_limit',
          detail: t('ruleGroups.scopeRpm', { scope: scopeLabel, rpm: r.requests_per_minute }),
        })
      }
    } catch { /* ignore */ }
    setRuleOptions(opts)
    ruleOptionsLoaded.current = true
    setLoadingRules(false)
  }

  function openAdd() {
    setEditId(null)
    setFormName('')
    setFormDesc('')
    setFormDenyAction('403')
    setFormEnabled(true)
    setFormItems([])
    setDialogOpen(true)
    fetchRuleOptions()
  }

  function openEdit(group: RuleGroup) {
    setEditId(group.id)
    setFormName(group.name)
    setFormDesc(group.description)
    setFormDenyAction(group.deny_action)
    setFormEnabled(group.enabled)
    setFormItems(
      (group.items || []).map(it => ({
        section: it.section,
        rule_type: it.rule_type,
        rule_id: it.rule_id,
        tempId: it.id,
      }))
    )
    setDialogOpen(true)
    fetchRuleOptions()
  }

  function addItemTo(section: 'include' | 'exclude' | 'require') {
    tempIdRef.current -= 1
    const allowedTypes = SECTION_ALLOWED_TYPES[section]
    setFormItems(prev => [
      ...prev,
      { section, rule_type: allowedTypes[0], rule_id: 0, tempId: tempIdRef.current },
    ])
  }

  function updateItem(index: number, field: string, value: string | number) {
    setFormItems(prev => {
      const next = [...prev]
      next[index] = { ...next[index], [field]: value }
      if (field === 'rule_type') {
        next[index].rule_id = 0
      }
      return next
    })
  }

  function removeItem(index: number) {
    setFormItems(prev => prev.filter((_, i) => i !== index))
  }

  async function handleSubmit() {
    if (!formName.trim()) { toast.error(t('ruleGroups.nameRequired')); return }
    const invalidItem = formItems.find(it => it.rule_id === 0)
    if (invalidItem) { toast.error(t('ruleGroups.selectRuleRequired')); return }
    setSubmitting(true)
    try {
      const items = formItems.map(({ section, rule_type, rule_id }) => ({ section, rule_type, rule_id }))
      if (editId) {
        await updateRuleGroup(editId, {
          name: formName,
          description: formDesc,
          deny_action: formDenyAction,
          enabled: formEnabled,
          items,
        })
      } else {
        await addRuleGroup({
          name: formName,
          description: formDesc,
          deny_action: formDenyAction,
          enabled: formEnabled,
          items,
        })
      }
      setDialogOpen(false)
      fetchGroups()
    } catch (err: any) {
      toast.error(err.message)
    }
    setSubmitting(false)
  }

  async function handleDelete(id: number) {
    if (!confirm(t('ruleGroups.confirmDelete'))) return
    try {
      await deleteRuleGroup(id)
      fetchGroups()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  async function handleToggle(group: RuleGroup) {
    try {
      await updateRuleGroup(group.id, { enabled: !group.enabled })
      fetchGroups()
    } catch (err: any) {
      toast.error(err.message)
    }
  }

  function getRuleOption(ruleType: string, ruleId: number): RuleOption | undefined {
    return ruleOptions.find(o => o.rule_type === ruleType && o.id === ruleId)
  }

  const sections: ('include' | 'exclude' | 'require')[] = ['include', 'exclude', 'require']

  function filterOptionsForSection(sec: 'include' | 'exclude' | 'require', ruleType: string): RuleOption[] {
    let opts = ruleOptions.filter(o => o.rule_type === ruleType)
    if (ruleType === 'ip_access') {
      if (sec === 'include' || sec === 'require') {
        opts = opts.filter(o => o.ip_rule_type === 'whitelist')
      } else if (sec === 'exclude') {
        opts = opts.filter(o => o.ip_rule_type === 'blacklist')
      }
    }
    return opts
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-sm font-medium">{t('accessLists.ruleGroups.title')}</h1>
        <button onClick={openAdd}
          className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90">
          {t('ruleGroups.createGroup')}
        </button>
      </div>

      {loadError && (
        <div className="border border-destructive/50 rounded-lg p-4 text-sm text-destructive">{loadError}</div>
      )}

      {loading && <div className="text-sm text-muted-foreground py-4 text-center">{t('common.loading')}</div>}

      {!loading && (
        <div className="space-y-3">
          {groups.map(g => {
            const isExpanded = expandedGroup === g.id
            const includeItems = (g.items || []).filter(it => it.section === 'include')
            const excludeItems = (g.items || []).filter(it => it.section === 'exclude')
            const requireItems = (g.items || []).filter(it => it.section === 'require')
            const totalItems = (g.items || []).length

            return (
              <div key={g.id} className="rounded-lg border p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    <StatusDot active={(g.route_binding_count ?? 0) > 0} />
                    <span className="text-sm font-medium">{g.name}</span>
                    <span className={`text-xs px-2 py-0.5 rounded-full ${
                      g.deny_action === '403' ? 'bg-orange-100 text-orange-700' : 'bg-gray-100 text-gray-600'
                    }`}>
                      {t('ruleGroups.deny', { action: g.deny_action === '403' ? '403' : '444' })}
                    </span>
                    <button onClick={() => handleToggle(g)}
                      className={`text-xs px-2 py-0.5 rounded-full cursor-pointer ${
                        g.enabled ? 'bg-emerald-100 text-emerald-700' : 'bg-gray-100 text-gray-500'
                      }`}>
                      {g.enabled ? t('common.enabled') : t('common.disabled')}
                    </button>
                    {totalItems > 0 && (
                      <span className="text-xs text-muted-foreground">{t('ruleGroups.ruleCount', { count: totalItems })}</span>
                    )}
                  </div>
                  <div className="flex items-center gap-2">
                    <button onClick={() => setExpandedGroup(isExpanded ? null : g.id)}
                      className="text-xs text-muted-foreground hover:text-foreground">
                      {isExpanded ? t('ruleGroups.collapse') : t('ruleGroups.expand')}
                    </button>
                    <button onClick={() => openEdit(g)}
                      className="text-xs text-muted-foreground hover:text-foreground">{t('common.edit')}</button>
                    <button onClick={() => handleDelete(g.id)}
                      className="text-xs text-destructive hover:text-destructive/80">{t('common.delete')}</button>
                  </div>
                </div>

                {g.description && (
                  <p className="text-xs text-muted-foreground">{g.description}</p>
                )}

                {!isExpanded && totalItems > 0 && (
                  <div className="flex flex-wrap gap-1">
                    {includeItems.length > 0 && (
                      <span className="text-xs px-2 py-0.5 rounded-full bg-emerald-50 text-emerald-700">
                        {t('ruleGroups.includeCount', { count: includeItems.length })}
                      </span>
                    )}
                    {excludeItems.length > 0 && (
                      <span className="text-xs px-2 py-0.5 rounded-full bg-red-50 text-red-700">
                        {t('ruleGroups.excludeCount', { count: excludeItems.length })}
                      </span>
                    )}
                    {requireItems.length > 0 && (
                      <span className="text-xs px-2 py-0.5 rounded-full bg-blue-50 text-blue-700">
                        {t('ruleGroups.requireCount', { count: requireItems.length })}
                      </span>
                    )}
                  </div>
                )}

                {isExpanded && (
                  <div className="space-y-2">
                    {sections.map(sec => {
                      const secItems = (g.items || []).filter(it => it.section === sec)
                      const meta = getSectionMeta(sec)
                      return (
                        <div key={sec}>
                          <div className="flex items-center gap-1.5 mb-1">
                            <span className={`text-xs px-2 py-0.5 rounded-full ${meta.bgColor} ${meta.color}`}>
                              {meta.label}
                            </span>
                            <span className="text-xs text-muted-foreground">{meta.shortDesc}</span>
                          </div>
                          {secItems.length === 0 ? (
                            <p className="text-xs text-muted-foreground/50 ml-6 italic">{t('ruleGroups.none')}</p>
                          ) : (
                            <div className="ml-6 flex flex-wrap gap-1">
                              {secItems.map(it => {
                                const opt = getRuleOption(it.rule_type, it.rule_id)
                                const typeColor = RULE_TYPE_COLORS[it.rule_type]?.color || ''
                                return (
                                  <span key={it.id} className={`text-xs px-2 py-0.5 rounded-full ${typeColor}`}>
                                    {opt?.shortLabel || opt?.label || `#${it.rule_id}`}
                                    <span className="text-muted-foreground ml-1">{opt?.detail}</span>
                                  </span>
                                )
                              })}
                            </div>
                          )}
                        </div>
                      )
                    })}
                  </div>
                )}

                {totalItems === 0 && (
                  <p className="text-xs text-muted-foreground italic">{t('common.noRules')}</p>
                )}
              </div>
            )
          })}

          {groups.length === 0 && (
            <div className="rounded-lg border border-dashed p-8 text-center text-sm text-muted-foreground">
              {t('ruleGroups.noGroups')}
            </div>
          )}
        </div>
      )}

      {dialogOpen && (
        <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
          <div className="bg-background rounded-lg p-6 w-full max-w-lg space-y-4 shadow-lg max-h-[90vh] overflow-y-auto">
            <h2 className="text-base font-medium">{editId ? t('ruleGroups.editGroup') : t('ruleGroups.createGroupTitle')}</h2>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="text-xs text-muted-foreground">{t('ruleGroups.nameLabel')}</label>
                <input value={formName} onChange={e => setFormName(e.target.value)}
                  placeholder={t('ruleGroups.namePlaceholder')}
                  className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
              </div>
              <div>
                <label className="text-xs text-muted-foreground">{t('ruleGroups.descLabel')}</label>
                <input value={formDesc} onChange={e => setFormDesc(e.target.value)}
                  placeholder={t('common.optional')}
                  className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring" />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="text-xs text-muted-foreground">{t('ruleGroups.denyAction')}</label>
                <select value={formDenyAction} onChange={e => setFormDenyAction(e.target.value as any)}
                  className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
                  <option value="403">{t('ruleGroups.deny403')}</option>
                  <option value="444">{t('ruleGroups.deny444')}</option>
                </select>
              </div>
              <div className="flex items-end gap-2 pb-0.5">
                <input type="checkbox" id="rg-enabled" checked={formEnabled}
                  onChange={e => setFormEnabled(e.target.checked)}
                  className="rounded mb-2" />
                <label htmlFor="rg-enabled" className="text-sm mb-1.5">{t('ruleGroups.enableGroup')}</label>
              </div>
            </div>

            <div className="space-y-0">
              <div className="flex items-center gap-1.5 mb-2">
                <label className="text-sm font-medium">{t('ruleGroups.ruleLayout')}</label>
                <span className="relative group">
                  <span className="inline-flex items-center justify-center w-4 h-4 rounded-full border text-[10px] text-muted-foreground cursor-help">?</span>
                  <div className="absolute left-5 top-1/2 -translate-y-1/2 z-50 hidden group-hover:block w-[320px] rounded-md border bg-popover p-3 text-xs text-popover-foreground shadow-md">
                    <p className="font-medium mb-1">{t('ruleGroups.orderHint')}</p>
                    <br />
                    <p>{t('ruleGroups.orderStep1')}</p>
                    <p>{t('ruleGroups.orderStep2')}</p>
                    <p>{t('ruleGroups.orderStep3')}</p>
                    <p className="pt-1 text-muted-foreground">{t('ruleGroups.orderExample')}</p>
                  </div>
                </span>
              </div>

              {loadingRules && (
                <p className="text-xs text-muted-foreground py-2">{t('ruleGroups.loadingRules')}</p>
              )}

              {!loadingRules && sections.map((sec, secIdx) => {
                const secItems = formItems.filter(it => it.section === sec)
                const meta = getSectionMeta(sec)
                return (
                  <div key={sec}>
                    {secIdx > 0 && (
                      <div className="flex items-center justify-center py-1">
                        <span className="text-muted-foreground text-xs">{t('ruleGroups.passThenContinue')}</span>
                      </div>
                    )}
                    <div className={`rounded-md border ${meta.borderColor}`}>
                      <div className={`flex items-center justify-between px-3 py-2 border-b rounded-t-md ${meta.bgColor}`}>
                        <div className="flex items-center gap-2">
                          <span className={`text-xs font-medium ${meta.color}`}>
                            {meta.label}
                          </span>
                          <span className="text-xs text-muted-foreground">{meta.shortDesc}</span>
                        </div>
                        <button onClick={() => addItemTo(sec)} type="button"
                          className="text-xs px-2.5 py-1 rounded-md border hover:bg-accent">
                          {t('ruleGroups.addRule')}
                        </button>
                      </div>
                      {secItems.length === 0 && (
                        <div className="px-3 py-3">
                          <p className="text-xs text-muted-foreground/60 italic">{meta.example}</p>
                        </div>
                      )}
                      {secItems.map(item => {
                        const idx = formItems.findIndex(i => i.tempId === item.tempId)
                        const selectedOpt = item.rule_id ? getRuleOption(item.rule_type, item.rule_id) : undefined
                        const allowedTypes = SECTION_ALLOWED_TYPES[sec]
                        const filteredRules = filterOptionsForSection(sec, item.rule_type)
                        return (
                          <div key={item.tempId} className="flex items-center gap-2 px-3 py-2 border-b last:border-0">
                            <select value={item.rule_type}
                              onChange={e => {
                                const newType = e.target.value as 'ip_access' | 'basic_auth' | 'rate_limit'
                                const filtered = filterOptionsForSection(sec, newType)
                                updateItem(idx, 'rule_type', newType)
                                if (!filtered.find(o => o.id === item.rule_id)) {
                                  updateItem(idx, 'rule_id', 0)
                                }
                              }}
                              className="px-2 py-1.5 text-xs border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring w-28 flex-shrink-0">
                              {Object.entries(RULE_TYPE_COLORS)
                                .filter(([key]) => allowedTypes.includes(key as any))
                                .map(([key]) => (
                                <option key={key} value={key}>{t(`ruleGroups.type${key.charAt(0).toUpperCase() + key.slice(1).replace(/_([a-z])/g, (_, c) => c.toUpperCase())}`)}</option>
                              ))}
                            </select>
                            <select value={item.rule_id}
                              onChange={e => updateItem(idx, 'rule_id', Number(e.target.value))}
                              className="px-2 py-1.5 text-xs border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring flex-1 min-w-0">
                              <option value={0}>{t('ruleGroups.selectRule')}</option>
                              {filteredRules.map(o => (
                                <option key={o.id} value={o.id}>{o.label}</option>
                              ))}
                              {filteredRules.length === 0 && <option disabled>{t('ruleGroups.noAvailableRules')}</option>}
                            </select>
                            {selectedOpt && (
                              <span className="text-xs text-muted-foreground flex-shrink-0 hidden sm:inline">
                                {selectedOpt.detail}
                              </span>
                            )}
                            <button onClick={() => removeItem(idx)} type="button"
                              className="text-xs text-destructive/60 hover:text-destructive flex-shrink-0 px-1">
                              ✕
                            </button>
                          </div>
                        )
                      })}
                    </div>
                  </div>
                )
              })}
            </div>

            <div className="flex items-center gap-2 justify-end pt-2">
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
