import { useState, type ReactNode } from 'react'
import { useI18n } from '@/i18n'

interface FormDialogProps {
  title: string
  submitting: boolean
  message?: string
  submitLabel?: string
  submittingLabel?: string
  onSubmit: () => void
  onCancel: () => void
  children: ReactNode
  wide?: boolean
}

interface TabDef {
  key: string
  label: string
  content: ReactNode
}

export function FormDialog({
  title,
  submitting,
  message,
  submitLabel,
  submittingLabel,
  onSubmit,
  onCancel,
  children,
  wide = false,
}: FormDialogProps) {
  const { t } = useI18n()
  const _submitLabel = submitLabel ?? t('form.confirmAdd')
  const _submittingLabel = submittingLabel ?? t('form.processing')
  return (
    <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
      <div className={`bg-background rounded-lg p-6 w-full ${wide ? 'max-w-lg' : 'max-w-md'} space-y-4 shadow-lg max-h-[90vh] overflow-y-auto`}>
        <h2 className="text-base font-medium">{title}</h2>
        <div className="space-y-3">{children}</div>
        {message && (
          <div className="text-sm text-muted-foreground flex items-center gap-2">
            {submitting && (
              <span className="inline-block w-4 h-4 border-2 border-muted-foreground border-t-transparent rounded-full animate-spin" />
            )}
            {message}
          </div>
        )}
        <div className="flex items-center gap-2 justify-end">
          <button onClick={() => { if (!submitting) onCancel() }}
            className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent disabled:opacity-50" disabled={submitting}>
            {t('form.cancel')}
          </button>
          <button onClick={onSubmit} disabled={submitting}
            className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50">
            {submitting ? _submittingLabel : _submitLabel}
          </button>
        </div>
      </div>
    </div>
  )
}

interface TabbedFormDialogProps extends Omit<FormDialogProps, 'children'> {
  tabs: TabDef[]
}

export function TabbedFormDialog({
  title,
  submitting,
  message,
  submitLabel,
  submittingLabel,
  onSubmit,
  onCancel,
  tabs,
}: TabbedFormDialogProps) {
  const { t } = useI18n()
  const _submitLabel = submitLabel ?? t('form.confirmAdd')
  const _submittingLabel = submittingLabel ?? t('form.processing')
  const [activeTab, setActiveTab] = useState(tabs[0]?.key ?? '')

  return (
    <div className="fixed inset-0 bg-black/40 flex items-center justify-center z-50">
      <div className="bg-background rounded-lg p-6 w-full max-w-md space-y-4 shadow-lg max-h-[90vh] overflow-y-auto">
        <h2 className="text-base font-medium">{title}</h2>

        <div className="flex border-b">
          {tabs.map(tab => (
            <button
              key={tab.key}
              onClick={() => setActiveTab(tab.key)}
              className={`px-4 py-2 text-sm font-medium transition-colors -mb-px border-b-2 ${
                activeTab === tab.key
                  ? 'border-primary text-primary'
                  : 'border-transparent text-muted-foreground hover:text-foreground'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="space-y-3">
          {tabs.map(tab => (
            <div key={tab.key} className={tab.key === activeTab ? 'space-y-3' : 'hidden'}>
              {tab.content}
            </div>
          ))}
        </div>

        {message && (
          <div className="text-sm text-muted-foreground flex items-center gap-2">
            {submitting && (
              <span className="inline-block w-4 h-4 border-2 border-muted-foreground border-t-transparent rounded-full animate-spin" />
            )}
            {message}
          </div>
        )}
        <div className="flex items-center gap-2 justify-end">
          <button onClick={() => { if (!submitting) onCancel() }}
            className="px-3 py-1.5 text-sm rounded-md border hover:bg-accent disabled:opacity-50" disabled={submitting}>
            {t('form.cancel')}
          </button>
          <button onClick={onSubmit} disabled={submitting}
            className="px-3 py-1.5 text-sm rounded-md bg-primary text-primary-foreground hover:bg-primary/90 disabled:opacity-50">
            {submitting ? _submittingLabel : _submitLabel}
          </button>
        </div>
      </div>
    </div>
  )
}
