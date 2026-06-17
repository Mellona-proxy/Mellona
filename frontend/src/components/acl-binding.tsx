import { useEffect, useState, useCallback } from 'react'
import {
  getAccessRules, getBasicAuth, getRateLimits,
  getRuleGroups, getRouteAclRules, getRouteRuleGroups,
  deleteRouteAclRule, bindRouteRuleGroups, updateRouteAclRules,
} from '@/lib/api'
import type { AccessRule, BasicAuthRule, RateLimitRule, RuleGroup, RouteAclRule, RouteRuleGroup } from '@/lib/api'
import { useI18n } from '@/i18n'

export type AclBindingMode = 'none' | 'rule' | 'group'

export interface AclBindingState {
  mode: AclBindingMode
  singleRule: {
    rule_type: 'ip_access' | 'basic_auth' | 'rate_limit'
    rule_id: number
    deny_action: '403' | '444'
  }
  groupIds: number[]
}

export function defaultAclBinding(): AclBindingState {
  return {
    mode: 'none',
    singleRule: { rule_type: 'ip_access', rule_id: 0, deny_action: '444' },
    groupIds: [],
  }
}

interface RuleOption {
  id: number
  label: string
  shortLabel: string
  rule_type: 'ip_access' | 'basic_auth' | 'rate_limit'
  detail: string
}

const RULE_TYPE_META: Record<string, { labelKey: string; icon: string }> = {
  ip_access: { labelKey: 'acl.ipAccess', icon: '' },
  basic_auth: { labelKey: 'acl.basicAuth', icon: '' },
  rate_limit: { labelKey: 'acl.rateLimit', icon: '' },
}

interface AclBindingProps {
  domain?: string
  value: AclBindingState
  onChange: (v: AclBindingState) => void
  disabled?: boolean
  idPrefix?: string
  compact?: boolean
}

export function AclBinding({ domain, value, onChange, disabled = false, idPrefix: _idPrefix = 'acl', compact = false }: AclBindingProps) {
  void _idPrefix
  const { t } = useI18n()
  const [ruleOptions, setRuleOptions] = useState<RuleOption[]>([])
  const [groups, setGroups] = useState<RuleGroup[]>([])
  const [loading, setLoading] = useState(false)

  const fetchData = useCallback(async () => {
    setLoading(true)
    try {
      const [accessRes, authRes, rateRes, groupsRes] = await Promise.all([
        getAccessRules().catch(() => ({ rules: [] as AccessRule[] })),
        getBasicAuth().catch(() => ({ rules: [] as BasicAuthRule[] })),
        getRateLimits().catch(() => ({ rules: [] as RateLimitRule[] })),
        getRuleGroups().catch(() => ({ groups: [] as RuleGroup[] })),
      ])

      const opts: RuleOption[] = []
      for (const r of accessRes.rules || []) {
        const typeLabel = r.rule_type === 'whitelist' ? t('acl.whitelist') : t('acl.blacklist')
        const isGeo = r.source === 'geoip'
        const geoTag = isGeo && r.country_code ? ` [${r.country_code.toUpperCase()}]` : ''
        const cidrDisplay = isGeo
          ? t('acl.cidrCount', { count: r.cidr.split(',').filter((s: string) => s.trim()).length })
          : r.cidr
        opts.push({
          id: r.id,
          label: `${r.name}${geoTag}（${typeLabel} ${cidrDisplay}）`,
          shortLabel: isGeo && r.country_code ? `${r.country_code.toUpperCase()} ${r.name}` : r.name,
          rule_type: 'ip_access',
          detail: isGeo && r.country_code ? `${typeLabel} · ${r.country_code.toUpperCase()}` : `${typeLabel} · ${r.cidr}`,
        })
      }
      for (const r of authRes.rules || []) {
        opts.push({
          id: r.id,
          label: `${r.name}（${t('acl.userLabel', { username: r.username })}）`,
          shortLabel: r.name,
          rule_type: 'basic_auth',
          detail: t('acl.userLabel', { username: r.username }),
        })
      }
      for (const r of rateRes.rules || []) {
        opts.push({
          id: r.id,
          label: `${r.name}（${r.scope === 'ip' ? t('acl.ipScope') : t('acl.domainScope')} ${r.requests_per_minute}/min）`,
          shortLabel: r.name,
          rule_type: 'rate_limit',
          detail: `${r.scope === 'ip' ? t('acl.ipScope') : t('acl.domainScope')} · ${r.requests_per_minute}/min`,
        })
      }
      setRuleOptions(opts)
      setGroups(groupsRes.groups || [])
    } catch { /* ignore */ }
    setLoading(false)
  }, []) // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => { fetchData() }, [fetchData])

  useEffect(() => {
    if (!domain) return
    const d = domain
    async function loadExisting() {
      try {
        const [aclRulesRes, groupBindingsRes] = await Promise.all([
          getRouteAclRules(d).catch(() => ({ rules: [] as RouteAclRule[] })),
          getRouteRuleGroups(d).catch(() => ({ bindings: [] as RouteRuleGroup[] })),
        ])
        const aclRules = aclRulesRes.rules || []
        const groupBindings = groupBindingsRes.bindings || []
        if (groupBindings.length > 0) {
          onChange({ mode: 'group', singleRule: { rule_type: 'ip_access', rule_id: 0, deny_action: '444' }, groupIds: groupBindings.map(b => b.group_id) })
        } else if (aclRules.length > 0) {
          const r = aclRules[0]
          onChange({ mode: 'rule', singleRule: { rule_type: r.rule_type, rule_id: r.rule_id, deny_action: r.deny_action }, groupIds: [] })
        }
      } catch { /* ignore */ }
    }
    loadExisting()
  }, [domain, onChange])

  function handleModeChange(mode: AclBindingMode) {
    if (mode === 'none') {
      onChange({ ...defaultAclBinding() })
    } else if (mode === 'rule') {
      onChange({ mode: 'rule', singleRule: { ...value.singleRule }, groupIds: [] })
    } else {
      onChange({ mode: 'group', singleRule: { rule_type: 'ip_access', rule_id: 0, deny_action: '444' }, groupIds: [...value.groupIds] })
    }
  }

  const filteredRules = ruleOptions.filter(o => o.rule_type === value.singleRule.rule_type)
  const selectedRuleOpt = value.singleRule.rule_id ? ruleOptions.find(o => o.rule_type === value.singleRule.rule_type && o.id === value.singleRule.rule_id) : undefined

  const sz = compact ? 'text-[11px]' : ''
  const szSm = compact ? 'text-[10px]' : 'text-xs'
  const szBase = compact ? 'text-[11px]' : 'text-sm'

  return (
    <div className={`space-y-3 ${sz}`}>
      <div className={`${szSm} text-muted-foreground rounded-md border bg-muted/30 p-2.5 space-y-1`}>
        <p>{t('acl.intro')}</p>
        <p>{t('acl.introNone')}</p>
        <p>{t('acl.introRule')}</p>
        <p>{t('acl.introGroup')}</p>
      </div>

      <div>
        <label className={`${szSm} text-muted-foreground`}>{t('acl.mode')}</label>
        <div className="mt-1.5 grid grid-cols-3 gap-2">
          {([
            { mode: 'none' as const, label: t('acl.none'), desc: t('acl.noneDesc') },
            { mode: 'rule' as const, label: t('acl.singleRule'), desc: t('acl.singleRuleDesc') },
            { mode: 'group' as const, label: t('acl.ruleGroup'), desc: t('acl.ruleGroupDesc') },
          ]).map(opt => (
            <button
              key={opt.mode}
              type="button"
              onClick={() => handleModeChange(opt.mode)}
              disabled={disabled}
              className={`px-3 py-2 ${szBase} rounded-md border text-center transition-colors ${
                value.mode === opt.mode
                  ? 'border-primary bg-primary/5 text-primary font-medium'
                  : 'border-border hover:bg-accent/50 text-muted-foreground'
              } disabled:opacity-50`}
            >
              <div>{opt.label}</div>
              <div className={`${szSm} font-normal mt-0.5`}>{opt.desc}</div>
            </button>
          ))}
        </div>
      </div>

      {loading && <p className={`${szSm} text-muted-foreground`}>{t('acl.loadingRules')}</p>}

      {value.mode === 'rule' && !loading && (
        <div className={`space-y-3 pl-2 border-l-2 border-primary/30`}>
          <div>
            <label className={`${szSm} text-muted-foreground`}>{t('acl.ruleType')}</label>
            <div className="mt-1 grid grid-cols-3 gap-2">
              {Object.entries(RULE_TYPE_META).map(([key, meta]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => onChange({ ...value, singleRule: { ...value.singleRule, rule_type: key as any, rule_id: 0 } })}
                  disabled={disabled}
                  className={`px-2 py-1.5 ${szSm} rounded-md border text-center transition-colors ${
                    value.singleRule.rule_type === key
                      ? 'border-primary bg-primary/5 text-primary font-medium'
                      : 'border-border hover:bg-accent/50 text-muted-foreground'
                  } disabled:opacity-50`}
                >
                  {meta.icon} {t(meta.labelKey)}
                </button>
              ))}
            </div>
          </div>

          <div>
            <label className={`${szSm} text-muted-foreground`}>{t('acl.selectRule')}</label>
            <select value={value.singleRule.rule_id}
              onChange={e => onChange({ ...value, singleRule: { ...value.singleRule, rule_id: Number(e.target.value) } })}
              disabled={disabled}
              className={`mt-1 w-full px-3 py-2 ${szBase} border rounded-md bg-background outline-none disabled:opacity-50`}>
              <option value={0}>{t('acl.selectRulePlaceholder')}</option>
              {filteredRules.map(o => (
                <option key={o.id} value={o.id}>{o.label}</option>
              ))}
              {filteredRules.length === 0 && <option disabled>{t('acl.noAvailableRules')}</option>}
            </select>
          </div>

          {selectedRuleOpt && (
            <div className={`rounded-md border bg-muted/30 px-3 py-2 ${szSm}`}>
              <span className="text-muted-foreground">{t('acl.selected')}</span>
              <span className="font-medium">{selectedRuleOpt.shortLabel}</span>
              <span className="text-muted-foreground ml-2">{selectedRuleOpt.detail}</span>
            </div>
          )}

          <div>
            <label className={`${szSm} text-muted-foreground`}>{t('acl.denyAction')}</label>
            <div className="mt-1 grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => onChange({ ...value, singleRule: { ...value.singleRule, deny_action: '444' } })}
                disabled={disabled}
                className={`px-3 py-2 ${szSm} rounded-md border text-left transition-colors ${
                  value.singleRule.deny_action === '444'
                    ? 'border-primary bg-primary/5 text-primary font-medium'
                    : 'border-border hover:bg-accent/50 text-muted-foreground'
                } disabled:opacity-50`}
              >
                <div>{t('acl.deny444')}</div>
                <div className="font-normal mt-0.5">{t('acl.deny444Desc')}</div>
              </button>
              <button
                type="button"
                onClick={() => onChange({ ...value, singleRule: { ...value.singleRule, deny_action: '403' } })}
                disabled={disabled}
                className={`px-3 py-2 ${szSm} rounded-md border text-left transition-colors ${
                  value.singleRule.deny_action === '403'
                    ? 'border-primary bg-primary/5 text-primary font-medium'
                    : 'border-border hover:bg-accent/50 text-muted-foreground'
                } disabled:opacity-50`}
              >
                <div>403 Forbidden</div>
                <div className="font-normal mt-0.5">{t('acl.deny403Desc')}</div>
              </button>
            </div>
          </div>

          <p className={`${szSm} text-muted-foreground`}>
            {t('acl.singleRuleHint')}
          </p>
        </div>
      )}

      {value.mode === 'group' && !loading && (
        <div className="space-y-3 pl-2 border-l-2 border-primary/30">
          {groups.length === 0 && (
            <div className="rounded-md border border-dashed p-4 text-center">
              <p className={`${szSm} text-muted-foreground`}>{t('acl.noGroups')}</p>
              <p className={`${szSm} text-muted-foreground mt-1`}>{t('acl.createGroupHint')}</p>
            </div>
          )}
          {groups.map(g => {
            const isSelected = value.groupIds.includes(g.id)
            const includeCount = (g.items || []).filter(it => it.section === 'include').length
            const excludeCount = (g.items || []).filter(it => it.section === 'exclude').length
            const requireCount = (g.items || []).filter(it => it.section === 'require').length
            return (
              <button
                key={g.id}
                type="button"
                onClick={() => {
                  const next = isSelected
                    ? value.groupIds.filter(id => id !== g.id)
                    : [...value.groupIds, g.id]
                  onChange({ ...value, groupIds: next })
                }}
                disabled={disabled}
                className={`w-full text-left p-3 rounded-md border transition-colors ${
                  isSelected
                    ? 'border-primary bg-primary/5'
                    : 'border-border hover:bg-accent/50'
                } disabled:opacity-50`}
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <span className={`w-4 h-4 rounded-full border-2 flex items-center justify-center ${
                      isSelected ? 'border-primary' : 'border-muted-foreground/30'
                    }`}>
                      {isSelected && <span className="w-2 h-2 rounded-full bg-primary" />}
                    </span>
                    <span className={`${szBase} font-medium`}>{g.name}</span>
                    <span className={`${szSm} px-1.5 py-0.5 rounded-full ${
                      g.enabled ? 'bg-emerald-100 text-emerald-700' : 'bg-gray-100 text-gray-500'
                    }`}>
                      {g.enabled ? t('acl.enabled') : t('acl.disabled')}
                    </span>
                  </div>
                  <span className={`${szSm} px-1.5 py-0.5 rounded-full ${
                    g.deny_action === '403' ? 'bg-orange-100 text-orange-700' : 'bg-gray-100 text-gray-600'
                  }`}>
                    {t('acl.deny', { action: g.deny_action })}
                  </span>
                </div>
                {g.description && (
                  <p className={`${szSm} text-muted-foreground mt-1 ml-6`}>{g.description}</p>
                )}
                {(g.items || []).length > 0 && (
                  <div className="flex flex-wrap gap-1 mt-1.5 ml-6">
                    {includeCount > 0 && (
                      <span className={`${szSm} px-1.5 py-0.5 rounded-full bg-emerald-100 text-emerald-700`}>
                        {t('acl.include', { count: includeCount })}
                      </span>
                    )}
                    {excludeCount > 0 && (
                      <span className={`${szSm} px-1.5 py-0.5 rounded-full bg-red-100 text-red-700`}>
                        {t('acl.exclude', { count: excludeCount })}
                      </span>
                    )}
                    {requireCount > 0 && (
                      <span className={`${szSm} px-1.5 py-0.5 rounded-full bg-blue-100 text-blue-700`}>
                        {t('acl.require', { count: requireCount })}
                      </span>
                    )}
                  </div>
                )}
              </button>
            )
          })}
        </div>
      )}
    </div>
  )
}

export async function saveAclBinding(domain: string, state: AclBindingState): Promise<void> {
  if (state.mode === 'none') {
    const [aclRulesRes, groupBindingsRes] = await Promise.all([
      getRouteAclRules(domain).catch(() => ({ rules: [] as RouteAclRule[] })),
      getRouteRuleGroups(domain).catch(() => ({ bindings: [] as RouteRuleGroup[] })),
    ])
    for (const r of aclRulesRes.rules || []) {
      await deleteRouteAclRule(r.id)
    }
    if ((groupBindingsRes.bindings || []).length > 0) {
      await bindRouteRuleGroups(domain, [])
    }
  } else if (state.mode === 'rule') {
    if (state.singleRule.rule_id === 0) return
    const groupBindingsRes = await getRouteRuleGroups(domain).catch(() => ({ bindings: [] as RouteRuleGroup[] }))
    if ((groupBindingsRes.bindings || []).length > 0) {
      await bindRouteRuleGroups(domain, [])
    }
    await updateRouteAclRules(domain, [{
      rule_type: state.singleRule.rule_type,
      rule_id: state.singleRule.rule_id,
      deny_action: state.singleRule.deny_action,
    }])
  } else if (state.mode === 'group') {
    const aclRulesRes = await getRouteAclRules(domain).catch(() => ({ rules: [] as RouteAclRule[] }))
    for (const r of aclRulesRes.rules || []) {
      await deleteRouteAclRule(r.id)
    }
    await bindRouteRuleGroups(domain, state.groupIds)
  }
}
