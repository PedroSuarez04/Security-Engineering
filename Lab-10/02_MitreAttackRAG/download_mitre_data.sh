#!/usr/bin/env bash
set -e

mkdir -p "$HOME/mitre-attack-data"

for domain in enterprise-attack mobile-attack ics-attack; do
    curl -fL --retry 3 \
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/$domain/$domain.json" \
    -o "$HOME/mitre-attack-data/$domain.json"
done
