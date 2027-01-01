import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export const PUBLIC_DIR = fileURLToPath(new URL('../public', import.meta.url));
const VERSION_LENGTH = 10;

const urls = new Map<string, string>();

/** The address of a file in public/. It changes with the content, so caches never serve an old one. */
export function assetUrl(name: string): string {
  const known = urls.get(name);
  if (known) return known;
  const hash = createHash('sha256').update(readFileSync(`${PUBLIC_DIR}/${name}`)).digest('hex');
  const url = `/static/${name}?v=${hash.slice(0, VERSION_LENGTH)}`;
  urls.set(name, url);
  return url;
}
