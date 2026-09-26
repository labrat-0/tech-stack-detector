#!/bin/sh
# Download the webappanalyzer fingerprint database (GPL-3.0, https://github.com/enthec/webappanalyzer)
# pinned to one commit, into ./data. Used by the Dockerfile and for local runs.
set -e
SHA=${1:-eea872af449e207e055398f7369d11ee48c8ea03}
BASE=https://raw.githubusercontent.com/enthec/webappanalyzer/$SHA/src
mkdir -p data/technologies
curl -fsSL "$BASE/categories.json" -o data/categories.json
for f in _ a b c d e f g h i j k l m n o p q r s t u v w x y z; do
  curl -fsSL "$BASE/technologies/$f.json" -o "data/technologies/$f.json"
done
echo "$SHA" > data/VERSION
