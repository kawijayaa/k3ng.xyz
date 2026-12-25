// Wide tables scroll inside a wrapper. Making the table itself scroll (display: block) would stop some
// screen readers from treating it as a table.
const text = (node) => node.value ?? (node.children ?? []).map(text).join('');
const find = (node, tag) => (node.children ?? []).flatMap((child) => (child.tagName === tag ? [child] : find(child, tag)));

export default function rehypeTableScroll() {
  const walk = (node) => {
    node.children = node.children?.map((child) => {
      if (child.type !== 'element' || child.tagName !== 'table') {
        if (child.children) walk(child);
        return child;
      }
      // Named after its columns, so two tables on a page can be told apart.
      const columns = find(child, 'th').map((cell) => text(cell).trim()).filter(Boolean).join(', ');
      return {
        type: 'element',
        tagName: 'div',
        properties: { className: ['table-scroll'], tabIndex: 0, role: 'region', ariaLabel: columns ? `Table: ${columns}` : 'Table' },
        children: [child],
      };
    });
  };
  return walk;
}
