#!/usr/bin/env bash
# Easiest way to try the project: installs dependencies on first run, then
# runs the local mock-program demo. No real target is contacted.
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v node >/dev/null 2>&1; then
  echo "Node.js was not found."
  echo "Install Node.js 22 LTS or newer from https://nodejs.org then run this script again."
  exit 1
fi

if [ ! -d node_modules ]; then
  echo "Installing dependencies (first run only)..."
  npm install
fi

echo "Running the local demo..."
npm run demo
echo
echo "Demo finished."
