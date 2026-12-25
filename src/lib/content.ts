import type { CollectionEntry } from 'astro:content';

export const cleanId = (id: string) => id.replace(/\.md$/, '');

export const writeupPath = (entry: CollectionEntry<'writeups'>) =>
  `/writeups/${cleanId(entry.id).replace(/\/index$/, '')}/`;

export const tagPath = (tag: string) => `/writeups/tags/${tag}/`;

export type CategoryIcon = 'Fingerprint' | 'Globe' | 'Binary' | 'Server';

// Each category is a "line": a coloured route bullet with a letter.
export const categories: Record<CategoryIcon, { name: string; key: string; letter: string }> = {
  Fingerprint: { name: 'Forensics', key: 'forensics', letter: 'F' },
  Globe: { name: 'Web', key: 'web', letter: 'W' },
  Binary: { name: 'Pwn', key: 'pwn', letter: 'P' },
  Server: { name: 'Boot2Root', key: 'boot2root', letter: 'B' },
};

// Challenges of one competition, in the order they appear everywhere.
export const challengesOf = (all: CollectionEntry<'writeups'>[], competition: CollectionEntry<'writeups'>) => {
  const parent = cleanId(competition.id).replace(/\/index$/, '');
  return all
    .filter((item) => item.data.icon && cleanId(item.id).startsWith(`${parent}/`))
    .sort((a, b) => a.data.title.localeCompare(b.data.title));
};

// 27.09.26
export const formatShortDate = (date: Date) => {
  const pad = (value: number) => String(value).padStart(2, '0');
  return `${pad(date.getUTCDate())}.${pad(date.getUTCMonth() + 1)}.${String(date.getUTCFullYear()).slice(-2)}`;
};

// 27 September 2026
export const formatLongDate = (date: Date) =>
  new Intl.DateTimeFormat('en-GB', {
    year: 'numeric',
    month: 'long',
    day: 'numeric',
    timeZone: 'UTC',
  }).format(date);

export const readingTime = (body = '') => {
  // Code is skimmed, so only the prose counts.
  const words = body
    .replace(/^```[\s\S]*?^```/gm, ' ')
    .replace(/!\[[^\]]*\]\([^)]*\)/g, ' ')
    .split(/\s+/)
    .filter(Boolean).length;
  return Math.max(1, Math.round(words / 220));
};

export const sortedPosts = (posts: CollectionEntry<'blog'>[]) =>
  [...posts].sort((a, b) => b.data.date.getTime() - a.data.date.getTime());

// Competition pages open with a note like "Rank: 4th/1182" and "Team Name: ...".
// Pull those out so the page can show them as facts; unknown values ("???") are skipped.
export const competitionFacts = (body = '') => {
  const note = body.match(/^> \[!NOTE\]\n((?:>.*\n?)*)/m)?.[1] ?? '';
  const value = (label: string) => {
    const found = note.match(new RegExp(`^>\\s*${label}:\\s*(.+)$`, 'm'))?.[1].trim();
    return found && !found.includes('??') ? found : undefined;
  };
  const rank = value('Rank');
  const [place, field] = rank?.split('/') ?? [];
  return { place: place?.trim(), field: field?.trim(), team: value('Team Name') };
};

// Every challenge, grouped by event (newest event first), as listed on the writeups page.
export const challengesByEvent = (all: CollectionEntry<'writeups'>[]) =>
  all
    .filter((item) => cleanId(item.id).endsWith('/index'))
    .sort((a, b) => (b.data.date?.getTime() ?? 0) - (a.data.date?.getTime() ?? 0))
    .flatMap((competition) => challengesOf(all, competition));

// Tags with how many challenges use them, most used first.
export const tagCounts = (all: CollectionEntry<'writeups'>[]) => {
  const counts = new Map<string, number>();
  for (const item of all) for (const tag of item.data.tags ?? []) counts.set(tag, (counts.get(tag) ?? 0) + 1);
  return [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
};

// The blank space Heros Bold leaves before each letter, in ems. It is a few pixels on big titles
// and differs by letter, so titles are pulled left by it to start exactly on the margin.
const bearings: [number, string][] = [
  [0, 'TWfjtvwy'],
  [0.016, 'AJVXYZadeqsxz02345789'],
  [0.031, 'CGOQScgo6'],
  [0.047, 'bkmpu'],
  [0.063, 'DFHIKMNPUhilnr1'],
  [0.078, 'BELR'],
];
export const titleEdge = (title: string) => {
  const space = bearings.find(([, letters]) => letters.includes(title[0]))?.[0] ?? 0;
  return `margin-left: ${-space}em`;
};
