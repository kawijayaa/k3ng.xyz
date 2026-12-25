import { unified } from '@astrojs/markdown-remark';
import { defineConfig } from 'astro/config';
import { remarkAlert } from 'remark-github-blockquote-alert';
import remarkAchievements from './src/lib/remark-achievements.mjs';
import sitemap from '@astrojs/sitemap';
import headers from './src/lib/headers.mjs';
import remarkContentImages from './src/lib/remark-content-images.mjs';
import remarkHeadingLevels from './src/lib/remark-heading-levels.mjs';
import rehypeTableScroll from './src/lib/rehype-table-scroll.mjs';
import remarkAlertTitles from './src/lib/remark-alert-titles.mjs';

export default defineConfig({
  site: 'https://k3ng.xyz',
  integrations: [sitemap({ filter: (page) => !page.endsWith('/search/') }), headers()],
  vite: {
    build: {
      chunkSizeWarningLimit: 550,
    },
  },
  markdown: {
    processor: unified({
      remarkPlugins: [remarkContentImages, remarkHeadingLevels, remarkAchievements, [remarkAlert, { tagName: 'blockquote' }], remarkAlertTitles],
      rehypePlugins: [rehypeTableScroll],
    }),
    shikiConfig: {
      theme: 'github-dark-default',
      // ```python title='app.py' puts the file's name above the code (CSS).
      transformers: [{
        name: 'title',
        pre(node) {
          const title = this.options.meta?.__raw?.match(/title=(['"])(.*?)\1/)?.[2];
          if (title) node.properties['data-title'] = title;
        },
      }],
    },
  },
});
