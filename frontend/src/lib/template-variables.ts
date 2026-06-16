/**
 * 声明式路由模板变量解析与替换
 *
 * 语法：${变量名}
 * 元数据：JSON 头部的 "_variables" 字段
 *
 * 示例模板：
 * {
 *   "_variables": {
 *     "domain": { "label": "Your Domain", "example": "cloud.example.com", "required": true },
 *     "upstream_host": { "label": "Nextcloud IP", "example": "192.168.1.100" }
 *   },
 *   "routes": [{ "domain": "${domain}", "upstream": "http://${upstream_host}:8080" }]
 * }
 */

export interface VariableMeta {
  label: string
  example?: string
  required?: boolean
}

export interface ExtractedVariable {
  name: string
  label: string
  example: string
  required: boolean
}

const VARIABLE_PATTERN = /\$\{(\w+)\}/g

/** 从 JSON 字符串中提取所有 ${变量名} */
export function extractVariables(jsonStr: string): ExtractedVariable[] {
  const meta = parseVariablesMeta(jsonStr)
  const found = new Set<string>()
  const results: ExtractedVariable[] = []

  // 从 _variables 元数据中获取已知变量
  if (meta) {
    for (const [name, m] of Object.entries(meta)) {
      found.add(name)
      results.push({
        name,
        label: m.label || name,
        example: m.example || '',
        required: m.required !== false,
      })
    }
  }

  // 扫描 JSON 中实际使用的变量（可能有变量在模板中使用但未在 _variables 中声明）
  const matches = jsonStr.matchAll(VARIABLE_PATTERN)
  for (const match of matches) {
    const name = match[1]
    if (!found.has(name)) {
      found.add(name)
      results.push({
        name,
        label: name,
        example: '',
        required: true,
      })
    }
  }

  return results
}

/** 解析 _variables 元数据 */
function parseVariablesMeta(jsonStr: string): Record<string, VariableMeta> | null {
  try {
    const parsed = JSON.parse(jsonStr)
    if (parsed._variables && typeof parsed._variables === 'object') {
      return parsed._variables as Record<string, VariableMeta>
    }
  } catch {
    // not valid JSON yet, ignore
  }
  return null
}

/** 检查 JSON 是否包含模板变量 */
export function hasVariables(jsonStr: string): boolean {
  return VARIABLE_PATTERN.test(jsonStr)
}

/** 用用户填写的值替换所有 ${变量名}，并移除 _variables 字段 */
export function replaceVariables(jsonStr: string, values: Record<string, string>): string {
  let result = jsonStr.replace(VARIABLE_PATTERN, (_match, name: string) => {
    return values[name] || ''
  })

  // 移除 _variables 字段（如果存在）
  try {
    const parsed = JSON.parse(result)
    if (parsed._variables) {
      delete parsed._variables
      result = JSON.stringify(parsed)
    }
  } catch {
    // 如果替换后不是合法 JSON，直接返回替换后的字符串
  }

  return result
}

/** 从变量名生成默认 label（domain → Domain, upstream_host → Upstream Host） */
export function variableNameToLabel(name: string): string {
  return name
    .split('_')
    .map(w => w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ')
}
