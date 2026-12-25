// The page title is the h1, so an article's own headings start at h2 whatever level they were written at
// (posts start at #, writeups at ###), and never skip a level on the way down.
export default function remarkHeadingLevels() {
  return (tree) => {
    const headings = tree.children.filter((node) => node.type === 'heading');
    const shift = 2 - Math.min(...headings.map(({ depth }) => depth));
    let previous = 1;
    for (const heading of headings) {
      heading.depth = Math.min(6, heading.depth + shift, previous + 1);
      previous = heading.depth;
    }
  };
}
