// The stops on the home page map, oldest first. It's a pick of the best ones, not everything.
// `about` is the entry's name on the About page (content/pages/about.md), which it links to.
// Results take their placing and month from there; organising roles have their month here.
export interface Stop {
  name: string;
  about: string;
  line: 'competing' | 'organising';
  month?: string;
  // The event's writeups, if there are any: its folder in content/writeups.
  writeups?: string;
}

export const stops: Stop[] = [
  { name: 'TCP1P CTF', about: 'CTF TCP1P International', line: 'competing', writeups: '2024/tcp1p-ctf' },
  { name: 'Cyber Jawara International', about: 'Cyber Jawara 2024 International', line: 'competing', writeups: '2024/cj-international' },
  { name: 'COMPFEST 16', about: 'Vice Person In Charge of CTF COMPFEST 16', line: 'organising', month: 'Nov 2024' },
  { name: 'BackdoorCTF', about: 'BackdoorCTF', line: 'competing' },
  { name: 'DownUnderCTF', about: 'DownUnderCTF Organiser', line: 'organising', month: 'Apr 2025' },
  { name: 'Australian Cyber Security Games', about: 'The Australian Cyber Security Games 2025', line: 'competing', writeups: '2025/the-australian-cyber-security-games-2025' },
  { name: 'BSides Brisbane', about: 'BSides Brisbane CTF Challenge Author', line: 'organising', month: 'Jul 2025' },
  { name: 'HackTheBox University CTF', about: 'HackTheBox University CTF 2025', line: 'competing' },
  { name: 'CrikeyCon 11', about: 'CrikeyCon 11 CTF Crew', line: 'organising', month: 'Feb 2026' },
  { name: 'BSides Brisbane', about: 'BSides Brisbane CTF 2026', line: 'competing' },
  { name: 'AISA Tech Skills CTF', about: 'AISA Queensland Tech Skills CTF', line: 'competing' },
];
