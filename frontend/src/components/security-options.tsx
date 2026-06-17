export interface SecurityOptionsState {
  ssl_enabled: boolean
  force_https: boolean
  hsts: boolean
  hsts_subdomains: boolean
  hsts_preload: boolean
  min_http_version: string
  ssl_verify: boolean
  enable_x_content_type_options: boolean
  enable_x_frame_options: boolean
  enable_referrer_policy: boolean
}

import { useI18n } from '@/i18n'

interface SecurityOptionsProps {
  value: SecurityOptionsState
  onChange: (v: SecurityOptionsState) => void
  disabled?: boolean
  showProxyOptions?: boolean
  showHsts?: boolean
  idPrefix?: string
}

export function SecurityOptions({
  value,
  onChange,
  disabled = false,
  showProxyOptions = false,
  showHsts = true,
  idPrefix = 'sec',
}: SecurityOptionsProps) {
  const { t } = useI18n()
  function toggle(field: keyof SecurityOptionsState) {
    onChange({ ...value, [field]: !value[field] })
  }

  function setField(field: keyof SecurityOptionsState, val: string | boolean) {
    onChange({ ...value, [field]: val })
  }

  return (
    <div className="space-y-2 pt-1">
      <label className="text-xs font-medium text-muted-foreground">{t('security.title')}</label>

      <div className="flex items-center gap-2">
        <input type="checkbox" id={`${idPrefix}-ssl`}
          checked={value.ssl_enabled} onChange={() => toggle('ssl_enabled')} disabled={disabled} />
        <label htmlFor={`${idPrefix}-ssl`} className="text-sm">{t('security.enableHttps')}</label>
      </div>

      <div className="flex items-center gap-2">
        <input type="checkbox" id={`${idPrefix}-force`}
          checked={value.force_https} onChange={() => toggle('force_https')} disabled={disabled} />
        <label htmlFor={`${idPrefix}-force`} className="text-sm">{t('security.forceHttps')}</label>
      </div>

      {showHsts && (
        <>
          <div className="flex items-center gap-2">
            <input type="checkbox" id={`${idPrefix}-hsts`}
              checked={value.hsts} onChange={() => toggle('hsts')} disabled={disabled} />
            <label htmlFor={`${idPrefix}-hsts`} className="text-sm">{t('security.enableHsts')}</label>
          </div>
          {value.hsts && (
            <>
              <div className="flex items-center gap-2 pl-4">
                <input type="checkbox" id={`${idPrefix}-hsts-sub`}
                  checked={value.hsts_subdomains} onChange={() => toggle('hsts_subdomains')} disabled={disabled} />
                <label htmlFor={`${idPrefix}-hsts-sub`} className="text-sm">{t('security.hstsSubdomains')}</label>
              </div>
              <div className="flex items-center gap-2 pl-4">
                <input type="checkbox" id={`${idPrefix}-hsts-preload`}
                  checked={value.hsts_preload} onChange={() => toggle('hsts_preload')} disabled={disabled} />
                <label htmlFor={`${idPrefix}-hsts-preload`} className="text-sm">{t('security.hstsPreload')}</label>
              </div>
            </>
          )}
        </>
      )}

      {showProxyOptions && (
        <>
          <div>
            <label className="text-xs text-muted-foreground">{t('security.minHttpVersion')}</label>
            <select value={value.min_http_version}
              onChange={e => setField('min_http_version', e.target.value)} disabled={disabled}
              className="mt-1 w-full px-3 py-2 text-sm border rounded-md bg-background outline-none">
              <option value="1.0">{t('security.http10')}</option>
              <option value="1.1">{t('security.http11')}</option>
              <option value="2.0">{t('security.http20')}</option>
            </select>
          </div>
          <div className="flex items-center gap-2">
            <input type="checkbox" id={`${idPrefix}-ssl-verify`}
              checked={value.ssl_verify} onChange={() => toggle('ssl_verify')} disabled={disabled} />
            <label htmlFor={`${idPrefix}-ssl-verify`} className="text-sm">{t('security.verifyUpstreamSsl')}</label>
          </div>
          <p className="text-xs text-muted-foreground pl-6">{t('security.selfSignedCertHint')}</p>
        </>
      )}

      <div className="border-t pt-2 mt-2 space-y-2">
        <label className="text-xs font-medium text-muted-foreground">{t('security.securityHeaders')}</label>
        <div className="flex items-center gap-2">
          <input type="checkbox" id={`${idPrefix}-xcto`}
            checked={value.enable_x_content_type_options} onChange={() => toggle('enable_x_content_type_options')} disabled={disabled} />
          <label htmlFor={`${idPrefix}-xcto`} className="text-sm">{t('security.xcto')}</label>
        </div>
        <p className="text-xs text-muted-foreground pl-6">{t('security.xctoHint')}</p>
        <div className="flex items-center gap-2">
          <input type="checkbox" id={`${idPrefix}-xfo`}
            checked={value.enable_x_frame_options} onChange={() => toggle('enable_x_frame_options')} disabled={disabled} />
          <label htmlFor={`${idPrefix}-xfo`} className="text-sm">{t('security.xfo')}</label>
        </div>
        <p className="text-xs text-muted-foreground pl-6">{t('security.xfoHint')}</p>
        <div className="flex items-center gap-2">
          <input type="checkbox" id={`${idPrefix}-rp`}
            checked={value.enable_referrer_policy} onChange={() => toggle('enable_referrer_policy')} disabled={disabled} />
          <label htmlFor={`${idPrefix}-rp`} className="text-sm">{t('security.rp')}</label>
        </div>
        <p className="text-xs text-muted-foreground pl-6">{t('security.rpHint')}</p>
      </div>
    </div>
  )
}

export function defaultSecurityOptions(): SecurityOptionsState {
  return {
    ssl_enabled: false,
    force_https: false,
    hsts: false,
    hsts_subdomains: false,
    hsts_preload: false,
    min_http_version: '1.0',
    ssl_verify: true,
    enable_x_content_type_options: true,
    enable_x_frame_options: true,
    enable_referrer_policy: true,
  }
}

export function routeEntryToSecurityOptions(r: RouteEntryLike): SecurityOptionsState {
  return {
    ssl_enabled: r.ssl_enabled,
    force_https: r.force_https,
    hsts: r.hsts,
    hsts_subdomains: r.hsts_subdomains,
    hsts_preload: r.hsts_preload,
    min_http_version: r.min_http_version,
    ssl_verify: r.ssl_verify,
    enable_x_content_type_options: r.enable_x_content_type_options,
    enable_x_frame_options: r.enable_x_frame_options,
    enable_referrer_policy: r.enable_referrer_policy,
  }
}

type RouteEntryLike = {
  ssl_enabled: boolean
  force_https: boolean
  hsts: boolean
  hsts_subdomains: boolean
  hsts_preload: boolean
  min_http_version: string
  ssl_verify: boolean
  enable_x_content_type_options: boolean
  enable_x_frame_options: boolean
  enable_referrer_policy: boolean
}
