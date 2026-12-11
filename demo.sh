#!/bin/sh
# Judge path, no API key needed: config check + offline demo + compare + tests.
set -e
cd "$(dirname "$0")"
python3 agent.py --check
python3 agent.py --demo
python3 agent.py --demo --compare BONK
python3 -m unittest discover -s tests
