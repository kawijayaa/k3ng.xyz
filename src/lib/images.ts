import type { ImageMetadata } from 'astro';

const files = import.meta.glob<{ default: ImageMetadata }>('/src/assets/images/**/*.{jpg,png}');

// The picture a post's frontmatter names as /images/...
export const contentImage = async (path: string) => {
  const load = files[`/src/assets${path}`];
  if (!load) throw new Error(`No such image: src/assets${path}`);
  return (await load()).default;
};
