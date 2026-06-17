import { createFileRoute } from '@tanstack/react-router'
import { useEffect, useState, useRef, useCallback } from 'react'
import { getRealtimeStats, getHistoryStats } from '@/lib/api'
import type { RealtimeStats } from '@/lib/api'
import { ActivityIcon, CheckCircleIcon, AlertTriangleIcon, WifiIcon } from 'lucide-react'
import { useI18n } from '@/i18n'
import { TrafficChart } from '@/components/traffic-chart'
import type { ChartPoint } from '@/components/traffic-chart'

export const Route = createFileRoute('/')({
  component: Index,
})

function Index() {
  const { t } = useI18n()
  const [stats, setStats] = useState<RealtimeStats | null>(null)
  const [error, setError] = useState('')
  const [reqRate, setReqRate] = useState<number | null>(null)
  const [chartData, setChartData] = useState<ChartPoint[]>([])
  const [total2xx, setTotal2xx] = useState<number>(0)
  const [total4xx5xx, setTotal4xx5xx] = useState<number>(0)
  const prevRef = useRef<RealtimeStats | null>(null)
  const timerRef = useRef<ReturnType<typeof setInterval> | null>(null)

  // 加载24小时历史数据（图表 + 卡片累计值）
  const fetchHistory = useCallback(async () => {
    try {
      const rows = await getHistoryStats()
      let sum2xx = 0, sum4xx = 0, sum5xx = 0
      const points: ChartPoint[] = rows.map(r => {
        sum2xx += r.status_2xx
        sum4xx += r.status_4xx
        sum5xx += r.status_5xx
        return {
          time: r.time,
          s2xx: r.status_2xx,
          s4xx5xx: r.status_4xx + r.status_5xx,
        }
      })
      setChartData(points)
      setTotal2xx(sum2xx)
      setTotal4xx5xx(sum4xx + sum5xx)
    } catch { /* ignore */ }
  }, [])

  // 实时轮询：更新请求速率和活跃连接数
  const fetchRealtime = useCallback(async () => {
    try {
      const data = await getRealtimeStats()
      const prev = prevRef.current
      if (prev) {
        setReqRate((data.total_requests - prev.total_requests) / 2)
      }
      prevRef.current = data
      setStats(data)
      setError('')
    } catch (err: any) {
      setError(err.message)
    }
  }, [])

  useEffect(() => {
    fetchHistory()
    fetchRealtime()
    // 每30秒刷新历史数据
    const historyTimer = setInterval(fetchHistory, 30000)
    // 每2秒刷新实时数据
    timerRef.current = setInterval(fetchRealtime, 2000)
    return () => {
      clearInterval(historyTimer)
      if (timerRef.current) clearInterval(timerRef.current)
    }
  }, [fetchHistory, fetchRealtime])

  const h = new Date().getHours()
  const greeting = h < 5 ? t('dashboard.greeting.lateNight') : h < 12 ? t('dashboard.greeting.morning') : h < 18 ? t('dashboard.greeting.afternoon') : t('dashboard.greeting.evening')

  const cards = [
    {
      label: t('dashboard.2xxResponse'),
      value: total2xx || '-',
      icon: CheckCircleIcon,
      color: 'text-emerald-600',
      bg: 'bg-emerald-500/10',
      valueColor: 'text-emerald-600',
    },
    {
      label: t('dashboard.4xx5xxResponse'),
      value: total4xx5xx || '-',
      icon: AlertTriangleIcon,
      color: 'text-rose-500',
      bg: 'bg-rose-500/10',
      valueColor: 'text-rose-500',
    },
    {
      label: t('dashboard.requestRate'),
      value: reqRate !== null ? `${reqRate.toFixed(1)} req/s` : '-',
      icon: ActivityIcon,
      color: 'text-blue-500',
      bg: 'bg-blue-500/10',
      valueColor: '',
    },
    {
      label: t('dashboard.activeConnections'),
      value: stats?.active_connections ?? '-',
      icon: WifiIcon,
      color: 'text-violet-500',
      bg: 'bg-violet-500/10',
      valueColor: '',
    },
  ]

  return (
    <div className="flex flex-1 flex-col gap-6">
      <div>
        <h1 className="text-2xl font-medium">{greeting}</h1>
        <p className="text-sm text-muted-foreground mt-1">{t('dashboard.whatToDo')}</p>
      </div>

      {error && (
        <div className="border border-destructive/50 rounded-lg p-4 text-sm text-destructive">
          {error}
        </div>
      )}

      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        {cards.map(c => (
          <div key={c.label} className="border rounded-lg p-4 space-y-3">
            <div className="flex items-center justify-between">
              <p className="text-sm text-muted-foreground">{c.label}</p>
              <c.icon className="size-4 text-muted-foreground/50" />
            </div>
            <p className={`text-2xl font-bold ${c.valueColor}`}>{c.value}</p>
          </div>
        ))}
      </div>

      <div className="mt-auto -mx-4 flex-1 min-h-0" style={{ maxHeight: 'calc(100vh - 260px)' }}>
        <TrafficChart data={chartData} />
      </div>
    </div>
  )
}
