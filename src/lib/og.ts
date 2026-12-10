// Link preview images (1200 × 630), drawn at build time in the site's own style.
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import satori from 'satori';
import { Resvg } from '@resvg/resvg-js';

const colours = {
  bg: '#161715',
  text: '#efeee6',
  muted: '#9c9e95',
  route: '#c3a3f5',
  field: '#6d45b3',
  fieldText: '#f6f2ff',
  sign: '#000',
  signText: '#fff',
};

// Arimo has the same shapes and widths as Arial, the site's fallback font.
const fontFile = (weight: number) =>
  readFile(join(process.cwd(), `node_modules/@fontsource/arimo/files/arimo-latin-${weight}-normal.woff`));
let fonts: Promise<{ name: string; data: Buffer; weight: 400 | 700; style: 'normal' }[]> | undefined;
const loadFonts = () =>
  (fonts ??= Promise.all([
    fontFile(400).then((data) => ({ name: 'Arimo', data, weight: 400 as const, style: 'normal' as const })),
    fontFile(700).then((data) => ({ name: 'Arimo', data, weight: 700 as const, style: 'normal' as const })),
  ]));

type Child = Element | string | false | undefined;
type Element = { type: string; props: { style: Record<string, unknown>; children?: Child | Child[] } };
const box = (style: Record<string, unknown>, ...children: Child[]): Element => ({
  type: 'div',
  props: { style: { display: 'flex', ...style }, children: children.filter((child) => child !== false && child !== undefined) },
});

const titleSize = (title: string) => (title.length > 60 ? 64 : title.length > 34 ? 78 : 96);

export interface Card {
  title: string;
  // Small line above the title, e.g. the event a challenge belongs to.
  kicker?: string;
  // Route bullet for a challenge's category.
  bullet?: { letter: string; name: string; colour: string };
  // Text at the bottom right, e.g. an event's dates.
  note?: string;
}

// The card's content sits in a box inset from the edges (padding on the root isn't taken off its size).
const card = ({ title, kicker, bullet, note }: Card) =>
  box(
    { width: 1200, height: 630, color: colours.text, background: colours.bg, fontFamily: 'Arimo' },
    box(
      { position: 'absolute', top: 56, right: 72, bottom: 64, left: 72, flexDirection: 'column' },
      // Header: wordmark over the thick rule, as on the site.
      box(
        { flexDirection: 'column' },
        box({ fontSize: 30, fontWeight: 700, letterSpacing: -0.5, paddingBottom: 18 }, 'k3ng.xyz'),
        box({ height: 6, background: colours.text }),
      ),
      box(
        { flexDirection: 'column', flexGrow: 1, justifyContent: 'center' },
        kicker && box({ fontSize: 30, fontWeight: 700, color: colours.muted, marginBottom: 20 }, kicker),
        box({ fontSize: titleSize(title), fontWeight: 700, lineHeight: 1.02, letterSpacing: -titleSize(title) * 0.04 }, title),
      ),
      // A stretch of line ending at this stop, and the category or note.
      box(
        { alignItems: 'center' },
        box({ width: 22, height: 22, borderRadius: 11, background: colours.route }),
        box({ width: 260, height: 6, background: colours.route }),
        box({ width: 34, height: 34, borderRadius: 17, background: colours.text }),
        box({ flexGrow: 1 }),
        bullet &&
          box(
            { alignItems: 'center', fontSize: 30 },
            box(
              { width: 44, height: 44, borderRadius: 22, alignItems: 'center', justifyContent: 'center', marginRight: 14, color: '#fff', background: bullet.colour, fontSize: 24, fontWeight: 700 },
              bullet.letter,
            ),
            bullet.name,
          ),
        note && box({ fontSize: 28, color: colours.muted }, note),
      ),
    ),
  );

// The default image: the home page's name over its purple field.
const siteCard = () =>
  box(
    { width: '100%', height: '100%', flexDirection: 'column', color: colours.text, background: colours.bg, fontFamily: 'Arimo' },
    box({ padding: '40px 72px 30px', fontSize: 250, fontWeight: 700, lineHeight: 0.85, letterSpacing: -16 }, 'k3ng.'),
    box(
      { flexGrow: 1, flexDirection: 'column', justifyContent: 'center', padding: '0 72px', color: colours.fieldText, background: colours.field, fontSize: 46, fontWeight: 700, lineHeight: 1.15, letterSpacing: -1 },
      box({}, 'Forensics enjoyer.'),
      box({}, 'Now on the other side of the flag.'),
    ),
  );

export const renderCard = async (input: Card | 'site') => {
  const svg = await satori((input === 'site' ? siteCard() : card(input)) as never, {
    width: 1200,
    height: 630,
    fonts: await loadFonts(),
  });
  return new Resvg(svg).render().asPng();
};
