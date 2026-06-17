import { AreaChart, Area, Tooltip, ResponsiveContainer } from 'recharts'
import { useTheme } from '@/components/theme-provider'
import { useI18n } from '@/i18n'

export interface ChartPoint {
  time: string
  s2xx: number
  s4xx5xx: number
}

/** 将 UTC bucket 时间（如 "2026-06-15 01:00"）转为本地 HH:mm */
function toLocalHHmm(utcBucket: string): string {
  const d = new Date(utcBucket + 'Z')
  if (isNaN(d.getTime())) return utcBucket
  return d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', hour12: false })
}

export function TrafficChart({ data }: { data: ChartPoint[] }) {
  const { resolved } = useTheme()
  const { t } = useI18n()

  const isDark = resolved === 'dark'
  const tooltipBg = isDark ? '#1a1a2e' : '#fff'
  const tooltipBorder = isDark ? '#2a2a3e' : '#e5e5e5'
  const tooltipText = isDark ? '#e0e0e0' : '#333'

  const localData = data.map(p => ({ ...p, localTime: toLocalHHmm(p.time) }))

  return (
    <div style={{ width: '100%', height: '100%' }}>
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={localData} margin={{ top: 8, right: 0, left: 0, bottom: 0 }}>
          <defs>
            <linearGradient id="grad2xx" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#22c55e" stopOpacity={0.3} />
              <stop offset="95%" stopColor="#22c55e" stopOpacity={0} />
            </linearGradient>
            <linearGradient id="grad4xx" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#ef4444" stopOpacity={0.25} />
              <stop offset="95%" stopColor="#ef4444" stopOpacity={0} />
            </linearGradient>
          </defs>
          <Tooltip
            contentStyle={{
              background: tooltipBg,
              border: `1px solid ${tooltipBorder}`,
              borderRadius: 8,
              color: tooltipText,
              fontSize: 12,
              boxShadow: '0 4px 12px rgba(0,0,0,0.15)',
            }}
            labelFormatter={(_label: string, payload: any[]) => {
              // payload[0].payload.localTime 是该数据点的本地时间
              if (payload && payload.length > 0 && payload[0].payload?.localTime) {
                return payload[0].payload.localTime
              }
              return _label
            }}
            formatter={(value: number, name: string) => {
              if (name === 's2xx') return [value, t('dashboard.2xxResponse')]
              return [value, t('dashboard.4xx5xxResponse')]
            }}
          />
          <Area
            type="monotone"
            dataKey="s2xx"
            stroke="#22c55e"
            strokeWidth={2}
            fill="url(#grad2xx)"
            dot={false}
            activeDot={{ r: 4, fill: '#22c55e' }}
            name="s2xx"
            isAnimationActive={false}
          />
          <Area
            type="monotone"
            dataKey="s4xx5xx"
            stroke="#ef4444"
            strokeWidth={2}
            fill="url(#grad4xx)"
            dot={false}
            activeDot={{ r: 4, fill: '#ef4444' }}
            name="s4xx5xx"
            isAnimationActive={false}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  )
}
