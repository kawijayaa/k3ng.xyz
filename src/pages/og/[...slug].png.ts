import type { APIRoute } from 'astro';
import { getCollection, type CollectionEntry } from 'astro:content';
import { categories, competitionsOf, eventOf, formatLongDate, writeupPath } from '../../lib/content';
import { renderCard, type Card } from '../../lib/og';

export async function getStaticPaths() {
  const all = await getCollection('writeups');
  const competitions = competitionsOf(all);
  const writeupCard = (entry: CollectionEntry<'writeups'>): Card => {
    if (entry.id.endsWith('/index')) {
      const { date, endDate } = entry.data;
      return {
        title: entry.data.title,
        kicker: 'Writeups',
        note: date && `${formatLongDate(date)}${endDate ? ` – ${formatLongDate(endDate)}` : ''}`,
      };
    }
    if (!entry.data.icon) throw new Error(`${entry.id} has no icon`);
    const category = categories[entry.data.icon];
    return {
      title: entry.data.title,
      kicker: eventOf(competitions, entry)?.data.title ?? 'Writeups',
      bullet: category,
    };
  };
  return [
    { params: { slug: 'site' }, props: { card: 'site' as const } },
    ...all.map((entry) => ({ params: { slug: writeupPath(entry).slice(1, -1) }, props: { card: writeupCard(entry) } })),
  ];
}

export const GET: APIRoute = async ({ props }) =>
  new Response(new Uint8Array(await renderCard(props.card as Card | 'site')), { headers: { 'Content-Type': 'image/png' } });
