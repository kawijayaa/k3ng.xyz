// Structures the About page's Experience and Achievements sections at render time.
// The authored Markdown stays intact: headings like "Event · 2nd Place · Mar 2025"
// are split into name, placing and date only in the generated HTML.

const MONTH_DATE = /^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4}$/;
const YEAR = /\b(20\d{2})\b/;

function text(node) {
  if (node.type === 'text' || node.type === 'inlineCode') return node.value;
  return node.children?.map(text).join('') ?? '';
}

function element(tag, className, children = [], extra = {}) {
  return {
    type: 'blockquote',
    data: { hName: tag, hProperties: { className, ...extra } },
    children,
  };
}

function inline(tag, className, value) {
  return {
    type: 'emphasis',
    data: { hName: tag, hProperties: { className } },
    children: value === undefined ? [] : [{ type: 'text', value }],
  };
}

function parseHeading(heading) {
  const parts = text(heading).split(' · ').map((part) => part.trim());
  const name = parts[0];
  const rank = parts.slice(1).find((part) => /winner|place|finalist/i.test(part)) ?? '';
  const date = parts.slice(1).find((part) => MONTH_DATE.test(part) || /^\d{4}$/.test(part)) ?? '';
  // Only rewrite plain-text headings; anything with inline formatting is left as authored.
  if (heading.children.length === 1 && heading.children[0].type === 'text') {
    heading.children[0].value = name;
  }
  return { name, rank, date };
}

function placing(rank) {
  if (/winner/i.test(rank)) return { mark: '1', medal: 'gold' };
  const place = rank.match(/(\d+)(st|nd|rd|th)/i);
  if (place) return { mark: place[1], medal: { 1: 'gold', 2: 'silver', 3: 'bronze' }[place[1]] ?? 'none' };
  if (/finalist/i.test(rank)) return { mark: 'F', medal: 'none' };
  return { mark: '–', medal: 'none' };
}

function experienceEntry(heading, body) {
  const { name, date } = parseHeading(heading);
  const since = text({ children: body }).match(/since (20\d{2})/i);
  const when = date.match(YEAR)?.[1] ?? (since ? `${since[1]}–` : name.match(YEAR)?.[1] ?? '');
  return element('section', 'profile-entry experience-entry', [
    inline('span', 'entry-year', when),
    heading,
    element('div', 'entry-body', body),
  ]);
}

function achievementEntry(heading, body) {
  const { name, rank, date } = parseHeading(heading);
  const { mark, medal } = placing(rank);
  return element('section', `profile-entry award-entry award-${medal}`, [
    element('span', 'entry-place', [{ type: 'text', value: mark }], { ariaHidden: 'true' }),
    element('div', 'entry-head', [heading, inline('span', 'entry-rank', rank)]),
    element('div', 'entry-body', body),
    inline('span', 'entry-date', date || name.match(YEAR)?.[1] || ''),
  ]);
}

export default function remarkAchievements() {
  return (tree) => {
    const output = [];
    for (let index = 0; index < tree.children.length; index++) {
      const node = tree.children[index];
      const section = node.type === 'heading' && node.depth === 2 ? text(node).toLowerCase() : '';
      if (section !== 'experience' && section !== 'achievements') {
        output.push(node);
        continue;
      }

      // Collect each "### heading" with the blocks that follow it.
      const groups = [];
      const loose = [];
      while (index + 1 < tree.children.length) {
        const next = tree.children[index + 1];
        if (next.type === 'heading' && next.depth <= 2) break;
        index++;
        if (next.type === 'heading' && next.depth === 3) groups.push({ heading: next, body: [] });
        else if (groups.length) groups.at(-1).body.push(next);
        else loose.push(next);
      }

      const entries = section === 'experience'
        ? groups.map(({ heading, body }) => experienceEntry(heading, body))
        : groups.map(({ heading, body }) => achievementEntry(heading, body));

      output.push(element('section', `profile-section profile-${section}`, [
        element('div', 'profile-head sign', [node]),
        ...loose,
        element('div', 'profile-entries', entries),
      ]));
    }
    tree.children = output;
  };
}
