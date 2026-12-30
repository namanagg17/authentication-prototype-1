import { generatePrivateJwk } from '../keys.js';

// Prints a new private key. Pass an existing key set on standard input to add to it.
const input = process.stdin.isTTY ? '' : await new Response(process.stdin as never).text();
const existing = input.trim() ? (JSON.parse(input) as { keys: unknown[] }).keys : [];
console.log(JSON.stringify({ keys: [...existing, await generatePrivateJwk()] }));
