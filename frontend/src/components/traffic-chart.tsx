import { AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer } from 'recharts'
import { useTheme } from '@/components/theme-provider'
import { useI18n } from '@/i18n'

export interface ChartPoint {
  time: string
  s2xx: number
  s4xx5xx: number
}

export function TrafficChart({ data }: { data: ChartPoint[] }) {
  const { resolved } = useTheme()
  const { t } = useI18n()

  const isDark = resolved === 'dark'
  const tooltipBg = isDark ? '#1a1a2e' : '#fff'
  const tooltipBorder = isDark ? '#2a2a3e' : '#e5e5e5'
  const tooltipText = isDark ? '#e0e0e0' : '#333'
  const axisColor = isDark ? 'rgba(255,255,255,0.25)' : 'rgba(0,0,0,0.2)'

  return (
    <div style={{ width: '100%', height: 240 }}>
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 16, right: 16, left: 0, bottom: 8 }}>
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
          <XAxis
            dataKey="time"
            tick={{ fill: axisColor, fontSize: 11 }}
            axisLine={false}
            tickLine={false}
            interval="preserveStartEnd"
          />
          <YAxis hide />
          <Tooltip
            contentStyle={{
              background: tooltipBg,
              border: `1px solid ${tooltipBorder}`,
              borderRadius: 8,
              color: tooltipText,
              fontSize: 12,
              boxShadow: '0 4px 12px rgba(0,0,0,0.15)',
            }}
            labelStyle={{ color: axisColor, marginBottom: 4 }}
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
