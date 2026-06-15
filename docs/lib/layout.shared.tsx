import type { BaseLayoutProps } from 'fumadocs-ui/layouts/shared';
import { i18n } from './i18n';
import { appName, gitConfig } from './shared';
import { zhCN } from '@fumadocs/language/zh-cn';
import { uiTranslations } from 'fumadocs-ui/i18n';

export const translations = i18n.translations().extend(uiTranslations()).preset('zh', zhCN());

export function baseOptions(locale: string = 'zh'): BaseLayoutProps {
  return {
    nav: {
      title: appName,
      url: `/${locale}`,
    },
    githubUrl: `https://github.com/${gitConfig.user}/${gitConfig.repo}`,
    links: [
      {
        type: 'main',
        text: '文档',
        url: `/${locale}/docs`,
      },
    ],
  };
}
