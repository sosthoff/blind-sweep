#!/usr/bin/env bash
# Install the Blind Sweep commit guard.
#   ./install_hooks.sh <repo>      just that repo
#   ./install_hooks.sh --global    every repo on this machine (sets core.hooksPath)
# Then:  git config --global blindsweep.vault <1Password Environment ID>
#        git config --global blindsweep.mode fix|block   (default fix)
set -euo pipefail
HOME_DIR="$(cd "$(dirname "$0")" && pwd)"
target="${1:?usage: install_hooks.sh <repo> | --global}"
if [ "$target" = "--global" ]; then
  dest="$HOME/.blind-sweep/hooks"
  mkdir -p "$dest"
  sed "s#__BLIND_SWEEP_HOME__#$HOME_DIR#" "$HOME_DIR/hooks/pre-commit" > "$dest/pre-commit"
  chmod +x "$dest/pre-commit"
  old="$(git config --global core.hooksPath || true)"
  [ -n "$old" ] && [ "$old" != "$dest" ] && echo "note: replacing global core.hooksPath ($old)"
  git config --global core.hooksPath "$dest"
  echo "Commit guard installed for all repos ($dest). Undo: git config --global --unset core.hooksPath"
else
  dest="$(git -C "$target" rev-parse --git-path hooks)"
  case "$dest" in /*) ;; *) dest="$target/$dest" ;; esac
  sed "s#__BLIND_SWEEP_HOME__#$HOME_DIR#" "$HOME_DIR/hooks/pre-commit" > "$dest/pre-commit"
  chmod +x "$dest/pre-commit"
  echo "Commit guard installed in $target"
fi
