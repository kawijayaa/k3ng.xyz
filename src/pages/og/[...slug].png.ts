// Link preview images, written out as static PNGs at build time.
import type { APIRoute } from 'astro';
import { getCollection, type CollectionEntry } from 'astro:content';
import { categories, cleanId, formatLongDate, writeupPath } from '../../lib/content';
import { renderCard, type Card } from '../../lib/og';

const categoryColours: Record<string, string> = {
  forensics: '#2f66e0',
  web: '#f39a1e',
  pwn: '#d0322a',
  boot2root: '#00803a',
};

export async function getStaticPaths() {
  const all = await getCollection('writeups');
  const competitions = all.filter((item) => cleanId(item.id).endsWith('/index'));
  const eventOf = (entry: CollectionEntry<'writeups'>) => {
    const parent = cleanId(entry.id).split('/').slice(0, -1).join('/');
    return competitions.find((item) => cleanId(item.id) === `${parent}/index`);
  };
  const writeupCard = (entry: CollectionEntry<'writeups'>): Card => {
    if (cleanId(entry.id).endsWith('/index')) {
      const { date, endDate } = entry.data;
      return {
        title: entry.data.title,
        kicker: 'Writeups',
        note: date && `${formatLongDate(date)}${endDate ? ` – ${formatLongDate(endDate)}` : ''}`,
      };
    }
    const category = categories[entry.data.icon ?? 'Fingerprint'];
    return {
      title: entry.data.title,
      kicker: eventOf(entry)?.data.title ?? 'Writeups',
      bullet: { letter: category.letter, name: category.name, colour: categoryColours[category.key] },
    };
  };
  return [
    { params: { slug: 'site' }, props: { card: 'site' as const } },
    ...all.map((entry) => ({ params: { slug: writeupPath(entry).slice(1, -1) }, props: { card: writeupCard(entry) } })),
  ];
}

export const GET: APIRoute = async ({ props }) =>
  new Response(new Uint8Array(await renderCard(props.card as Card | 'site')), { headers: { 'Content-Type': 'image/png' } });
