import { createContext, useContext, useState, useCallback, createElement, type ReactNode } from 'react'

const STORAGE_KEY = 'content_width'
const DEFAULT_WIDTH = 0

const ContentWidthContext = createContext<{
  contentWidth: number
  setContentWidth: (w: number) => void
}>({
  contentWidth: DEFAULT_WIDTH,
  setContentWidth: () => {},
})

export function ContentWidthProvider({ children }: { children: ReactNode }) {
  const [contentWidth, setContentWidthState] = useState<number>(() => {
    const saved = localStorage.getItem(STORAGE_KEY)
    if (saved === null) return DEFAULT_WIDTH
    const n = parseInt(saved, 10)
    return isNaN(n) ? DEFAULT_WIDTH : n
  })

  const setContentWidth = useCallback((w: number) => {
    localStorage.setItem(STORAGE_KEY, String(w))
    setContentWidthState(w)
  }, [])

  return createElement(ContentWidthContext.Provider, { value: { contentWidth, setContentWidth } }, children)
}

export function useContentWidth() {
  return useContext(ContentWidthContext)
}
