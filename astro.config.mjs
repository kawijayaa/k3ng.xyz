import { unified } from '@astrojs/markdown-remark';
import { defineConfig } from 'astro/config';
import { remarkAlert } from 'remark-github-blockquote-alert';
import remarkAchievements from './src/lib/remark-achievements.mjs';
import remarkAlertTitles from './src/lib/remark-alert-titles.mjs';

export default defineConfig({
  site: 'https://k3ng.xyz',
  vite: {
    build: {
      chunkSizeWarningLimit: 550,
    },
  },
  markdown: {
    processor: unified({
      remarkPlugins: [remarkAchievements, [remarkAlert, { tagName: 'blockquote' }], remarkAlertTitles],
    }),
    shikiConfig: {
      theme: 'github-dark-default',
      wrap: true,
    },
  },
});
