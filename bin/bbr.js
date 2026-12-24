#!/usr/bin/env node
// Thin launcher: prefer the compiled entrypoint, fall back to running the
// TypeScript sources directly on Node >= 22.18 (native type stripping).
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const dist = new URL('../dist/cli.js', import.meta.url);
const src = new URL('../src/cli.ts', import.meta.url);
const target = existsSync(fileURLToPath(dist)) ? dist : src;

const { main } = await import(target.href);
process.exitCode = await main(process.argv.slice(2));
