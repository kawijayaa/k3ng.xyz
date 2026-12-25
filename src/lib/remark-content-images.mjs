// Posts refer to their pictures as /images/..., which live in src/assets/images. Pointing them there
// lets Astro compress them and give them a width and height; the Markdown keeps its short paths.
import { dirname, join, relative } from 'node:path';

const folder = join(process.cwd(), 'src/assets/images');

export default function remarkContentImages() {
  return (tree, file) => {
    const from = dirname(file.path);
    const walk = (node) => {
      if (node.type === 'image' && node.url.startsWith('/images/')) {
        const path = relative(from, join(folder, node.url.slice('/images/'.length)));
        node.url = path.startsWith('.') ? path : `./${path}`;
        // The column is 692px wide at most; the src itself stays full size, for opening on its own.
        node.data = { ...node.data, hProperties: { widths: [480, 720, 1080, 1440], sizes: '(min-width: 761px) 692px, calc(100vw - 40px)' } };
      }
      node.children?.forEach(walk);
    };
    walk(tree);
  };
}
