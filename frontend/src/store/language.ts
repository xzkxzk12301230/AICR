import { create } from 'zustand'
import { persist } from 'zustand/middleware'
import i18n from '@/i18n'
import zhCN from 'antd/locale/zh_CN'
import enUS from 'antd/locale/en_US'

interface LanguageState {
  language: string
  setLanguage: (lang: string) => void
  getAntdLocale: () => typeof zhCN
}

const languageKey = 'aicr-language'

function readInitialLanguage() {
  const raw = localStorage.getItem(languageKey)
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

export const useLanguageStore = create<LanguageState>()(
  persist(
    (set, get) => ({
      language: readInitialLanguage(),
      setLanguage: (lang: string) => {
        localStorage.setItem(languageKey, lang)
        i18n.changeLanguage(lang)
        set({ language: lang })
      },
      getAntdLocale: () => {
        return get().language === 'en-US' ? enUS : zhCN
      },
    }),
    {
      name: 'aicr-language-store',
    }
  )
)
