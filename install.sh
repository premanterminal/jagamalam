#!/bin/sh
# Run from a clone: ./install.sh
set -eu
cd "$(dirname "$0")"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))' || { echo "Python 3.8+ required"; exit 1; }
[ -f .env ] || { cp .env.example .env; chmod 600 .env; }
python3 -m unittest discover -s tests -t .
echo "Next: edit .env, then run: python3 -m jagamalam test  (see docs/guide)"
