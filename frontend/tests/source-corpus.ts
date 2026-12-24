import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

function walk(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) {
      out.push(...walk(full));
    } else if (full.endsWith('.ts') || full.endsWith('.tsx')) {
      out.push(full);
    }
  }
  return out;
}

/**
 * Combined source of the decomposed console app shell (`src/App.tsx`,
 * `src/features/**`, `src/hooks/**`) so structural guards stay honest after
 * Phase 6 decomposition.
 */
export function readAppCorpus(): string {
  const src = join(process.cwd(), 'src');
  const files = [
    join(src, 'App.tsx'),
    ...walk(join(src, 'features')),
    ...walk(join(src, 'hooks')),
  ];
  return files.map((f) => readFileSync(f, 'utf8')).join('\n');
}
