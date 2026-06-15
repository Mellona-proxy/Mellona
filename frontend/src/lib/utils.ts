import { clsx, type ClassValue } from "clsx"
import { twMerge } from "tailwind-merge"

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

/**
 * 将后端返回的时间字符串转为本地时区显示。
 * 后端存在两种格式：
 * - SQLite datetime('now')：'2026-06-14 12:00:00'（UTC 但无时区后缀）
 * - chrono RFC3339：'2026-06-14T12:00:00+00:00'（带时区）
 * 对于无时区后缀的字符串，追加 'Z' 使 JS 按UTC解析，再转为本地时区。
 */
export function formatTime(timeStr: string | null | undefined): string {
  if (!timeStr) return '-'
  try {
    const s = timeStr.trim()
    // 已经带时区信息（Z 或 ±HH:MM）→ 直接解析
    if (/[Zz]$/.test(s) || /[+-]\d{2}:\d{2}$/.test(s)) {
      return new Date(s).toLocaleString()
    }
    // 无时区后缀 → 追加 Z 按 UTC 解析
    return new Date(s + 'Z').toLocaleString()
  } catch {
    return timeStr
  }
}

/**
 * 仅格式化日期部分（用于证书过期等场景）
 */
export function formatDate(dateStr: string | null | undefined): string {
  if (!dateStr) return '-'
  try {
    const s = dateStr.trim()
    if (/[Zz]$/.test(s) || /[+-]\d{2}:\d{2}$/.test(s)) {
      return new Date(s).toLocaleDateString()
    }
    return new Date(s + 'Z').toLocaleDateString()
  } catch {
    return dateStr
  }
}
