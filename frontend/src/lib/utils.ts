import { clsx, type ClassValue } from "clsx"
import { twMerge } from "tailwind-merge"

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

/**
 * 解析后端返回的时间字符串为 Date 对象。
 * 兼容三种格式：
 * - ISO 8601（新格式）：'2026-06-14T12:00:00Z' 或 '2026-06-14T12:00:00+00:00'
 * - SQLite datetime（旧格式）：'2026-06-14 12:00:00'（UTC 但无时区后缀）
 * - ASN.1（证书旧格式）：'Sep 12 10:18:11 2026 GMT'
 * 所有时间均按 UTC 解析，返回 Date 对象供调用方按本地时区显示。
 */
export function parseUTCTime(timeStr: string): Date | null {
  const s = timeStr.trim()
  if (!s) return null
  try {
    // 带 Z 或 ±HH:MM 后缀 → 标准 ISO 8601，直接解析
    if (/[Zz]$/.test(s) || /[+-]\d{2}:\d{2}$/.test(s)) {
      const d = new Date(s)
      return isNaN(d.getTime()) ? null : d
    }
    // ASN.1 格式（如 "Sep 12 10:18:11 2026 GMT"）→ 浏览器可直接解析
    if (/GMT$/.test(s)) {
      const d = new Date(s)
      return isNaN(d.getTime()) ? null : d
    }
    // 无时区后缀（SQLite datetime 旧格式）→ 追加 Z 按 UTC 解析
    const d = new Date(s + 'Z')
    return isNaN(d.getTime()) ? null : d
  } catch {
    return null
  }
}

/**
 * 将后端返回的时间字符串转为本地时区显示（日期+时间）。
 */
export function formatTime(timeStr: string | null | undefined): string {
  if (!timeStr) return '-'
  const d = parseUTCTime(timeStr)
  if (!d) return timeStr
  return d.toLocaleString()
}

/**
 * 将后端返回的时间字符串转为本地时区显示（仅日期）。
 */
export function formatDate(dateStr: string | null | undefined): string {
  if (!dateStr) return '-'
  const d = parseUTCTime(dateStr)
  if (!d) return dateStr
  return d.toLocaleDateString()
}
