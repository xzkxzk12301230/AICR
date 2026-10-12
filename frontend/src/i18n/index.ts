import i18n from 'i18next'
import { initReactI18next } from 'react-i18next'
import zhCN from './locales/zh-CN.json'
import enUS from './locales/en-US.json'

// 从 localStorage 读取语言偏好，并兼容旧的 zustand persist JSON 值。
function readSavedLanguage() {
  const raw = localStorage.getItem('aicr-language')
  if (!raw) return 'zh-CN'
  if (raw === 'zh-CN' || raw === 'en-US') return raw
  try {
    const parsed = JSON.parse(raw)
    const value = parsed?.state?.language || parsed?.language
    if (value === 'zh-CN' || value === 'en-US') return value
  } catch {
    // Ignore invalid persisted state and fall back to Chinese.
  }
  return 'zh-CN'
}

const savedLang = readSavedLanguage()

i18n.use(initReactI18next).init({
  resources: {
    'zh-CN': { translation: zhCN },
    'en-US': { translation: enUS },
  },
  lng: savedLang,
  fallbackLng: 'zh-CN',
  interpolation: {
    escapeValue: false,
  },
})

export default i18n
