#!/usr/bin/env bash
# Hourly self-update for the laptop install (run by osint-vault-update.timer).
# Fast-forwards to the newest pushed version; if the new version does not even start, it goes back.
# Only the app restarts, the tunnel keeps running, so the public address stays the same.
set -u
cd "$(dirname "${BASH_SOURCE[0]}")/../.." || exit 0
git fetch -q origin || { echo "nincs net, később újrapróbálom"; exit 0; }
up="$(git rev-parse '@{u}' 2>/dev/null)" || exit 0
old="$(git rev-parse HEAD)"
[ "$old" = "$up" ] && exit 0
git merge -q --ff-only "$up" || { echo "helyi módosítás miatt nem frissítek (git status)"; exit 0; }
if python3 -m py_compile dork.py && python3 dork.py --version >/dev/null 2>&1; then
  systemctl --user restart osint-vault.service
  echo "frissítve: $(git log --oneline -1)"
else
  git reset -q --hard "$old"
  echo "az új verzió nem indult el, visszaállítva: $(git log --oneline -1)"
fi
