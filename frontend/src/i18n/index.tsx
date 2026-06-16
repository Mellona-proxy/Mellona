import i18n from 'i18next'
import { initReactI18next, useTranslation } from 'react-i18next'
import LanguageDetector from 'i18next-browser-languagedetector'
import zhCN from './locales/zh-CN.json'
import en from './locales/en.json'

export const availableLangs = ['zh-CN', 'en'] as const

export const langLabels: Record<string, string> = {
  'zh-CN': '简体中文',
  'en': 'English',
}

const customDetector = {
  name: 'customBrowserDetector',
  lookup() {
    const saved = localStorage.getItem('lang')
    if (saved === 'zh-CN' || saved === 'en') return saved
    const nav = navigator.language || ''
    if (nav.startsWith('zh')) return 'zh-CN'
    return 'en'
  },
  cacheUserLanguage(lng: string) {
    localStorage.setItem('lang', lng)
  },
}

const languageDetector = new LanguageDetector()
languageDetector.addDetector(customDetector)

i18n
  .use(languageDetector)
  .use(initReactI18next)
  .init({
    resources: {
      'zh-CN': { translation: zhCN },
      'en': { translation: en },
    },
    fallbackLng: 'en',
    interpolation: {
      escapeValue: false,
      prefix: '{',
      suffix: '}',
    },
    detection: {
      order: ['customBrowserDetector'],
      caches: ['customBrowserDetector'],
    },
  })

export { i18n }

export function useI18n() {
  const { t, i18n: instance } = useTranslation()
  return {
    lang: instance.language,
    setLang: (lang: string) => instance.changeLanguage(lang),
    t,
  }
}
