// Runs after remark-github-blockquote-alert. Callouts are styled as service notices, so their
// titles read "Note" rather than "NOTE", and the GitHub icon is dropped for a plain coloured dot (CSS).
export default function remarkAlertTitles() {
  const walk = (node) => {
    if (node.type === 'paragraph' && node.data?.hProperties?.className === 'markdown-alert-title') {
      node.children = node.children
        .filter((child) => child.type === 'text')
        .map((child) => ({ ...child, value: child.value.charAt(0) + child.value.slice(1).toLowerCase() }));
      return;
    }
    node.children?.forEach(walk);
  };
  return walk;
}
