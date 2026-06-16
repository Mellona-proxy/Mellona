"use client"

import { useState, useMemo } from "react"
import { extractVariables, replaceVariables, variableNameToLabel, type ExtractedVariable } from "@/lib/template-variables"
import { useI18n } from "@/i18n"

interface DeclareImportDialogProps {
  open: boolean
  onClose: () => void
  onImport: (json: string) => Promise<void>
}

export function DeclareImportDialog({ open, onClose, onImport }: DeclareImportDialogProps) {
  const { t } = useI18n()
  const [jsonStr, setJsonStr] = useState("")
  const [submitting, setSubmitting] = useState(false)
  const [variableValues, setVariableValues] = useState<Record<string, string>>({})

  const variables: ExtractedVariable[] = useMemo(() => {
    if (!jsonStr.trim()) return []
    return extractVariables(jsonStr)
  }, [jsonStr])

  const needsVariables = variables.length > 0
  const allFilled = variables.every(v => !v.required || variableValues[v.name]?.trim())

  function handleJsonChange(val: string) {
    setJsonStr(val)
    // 保留已有值，新增变量初始化为空
    setVariableValues(prev => {
      const next = { ...prev }
      for (const v of extractVariables(val)) {
        if (!(v.name in next)) {
          next[v.name] = ""
        }
      }
      return next
    })
  }

  async function handleSubmit() {
    if (!jsonStr.trim()) return
    setSubmitting(true)
    try {
      const finalJson = needsVariables ? replaceVariables(jsonStr, variableValues) : jsonStr
      await onImport(finalJson)
      handleClose()
    } catch {
      // error handled by parent
    } finally {
      setSubmitting(false)
    }
  }

  function handleClose() {
    setJsonStr("")
    setVariableValues({})
    setSubmitting(false)
    onClose()
  }

  if (!open) return null

  return (
    <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
      <div className="bg-background rounded-lg p-6 w-full max-w-lg space-y-4 shadow-lg max-h-[90vh] overflow-y-auto">
        <h2 className="text-base font-medium">{t('common.declarativeImportTitle')}</h2>
        <p className="text-xs text-muted-foreground">{t('common.declarativeImportHint')}</p>

        <textarea
          className="w-full h-48 text-sm rounded-md border bg-background px-3 py-2 font-mono resize-none"
          placeholder={t('common.declarativeImportPlaceholder')}
          value={jsonStr}
          onChange={e => handleJsonChange(e.target.value)}
        />

        {needsVariables && (
          <div className="space-y-3">
            <p className="text-xs font-medium text-muted-foreground">{t('common.templateVariablesTitle')}</p>
            {variables.map(v => (
              <div key={v.name} className="space-y-1">
                <label className="text-xs text-muted-foreground">
                  {v.label}
                  {v.required && <span className="text-destructive ml-0.5">*</span>}
                </label>
                <input
                  type="text"
                  className="w-full px-3 py-1.5 text-sm border rounded-md bg-background outline-none focus:ring-1 focus:ring-ring"
                  placeholder={v.example || variableNameToLabel(v.name)}
                  value={variableValues[v.name] || ""}
                  onChange={e => setVariableValues(prev => ({ ...prev, [v.name]: e.target.value }))}
                />
              </div>
            ))}
          </div>
        )}

        <div className="flex items-center gap-2 justify-end">
          <button onClick={handleClose}
            className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent">{t('common.cancel')}</button>
          <button
            onClick={handleSubmit}
            disabled={submitting || !jsonStr.trim() || (needsVariables && !allFilled)}
            className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50">
            {submitting ? t('common.processing') : t('common.declarativeImport')}
          </button>
        </div>
      </div>
    </div>
  )
}
