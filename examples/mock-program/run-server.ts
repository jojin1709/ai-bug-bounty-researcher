/**
 * Start the local mock program for manual browsing.
 *
 * Run with: npm run mock
 * Then open the printed 127.0.0.1 URL in your browser. Stop with Ctrl+C.
 * This binds to 127.0.0.1 only and is never exposed to a network by default.
 */

import { startMockTarget } from './mock-target.ts';

const server = await startMockTarget();
console.log(`Mock program running at ${server.origin}`);
console.log('Local test accounts: alice@test.local, bob@test.local, admin@test.local');
console.log('Press Ctrl+C to stop.');

let closed = false;
async function shutdown(): Promise<void> {
  if (closed) return;
  closed = true;
  await server.close();
  process.exit(0);
}
process.on('SIGINT', () => void shutdown());
process.on('SIGTERM', () => void shutdown());

await new Promise<void>(() => {
  // Keep the process alive until Ctrl+C / SIGTERM.
});
