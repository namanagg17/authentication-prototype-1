import { generatePrivateJwk } from '../keys.js';

// Prints a new private key set. With --add, reads an existing set from standard input
// and adds a key to it. Without the flag it never waits for input, so scripts can't hang.
const input = process.argv.includes('--add')
  ? await new Response(process.stdin as never).text()
  : '{"keys":[]}';
const { keys } = JSON.parse(input) as { keys: unknown[] };
console.log(JSON.stringify({ keys: [...keys, await generatePrivateJwk()] }));
