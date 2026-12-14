#!/usr/bin/env bash
# Publish gatepost 0.1.0 to github.com/davidpluharik-wq/gatepost.
#
# Run this once, from your own terminal, where you are authenticated to GitHub
# with an account that can write to davidpluharik-wq:
#
#     cd ~/Desktop/GitHub-Factory/projects/gatepost
#     ./publish.sh
#
# It is safe to run twice: each step checks whether it already happened. It
# never force-pushes and never touches any other repository.

set -euo pipefail

cd "$(dirname "$0")"

REPO="davidpluharik-wq/gatepost"
DESCRIPTION="Audit an OpenSSH sshd_config with the semantics sshd itself uses."
TOPICS='{"names":["ssh","openssh","sshd","security","hardening","audit","linux","cli"]}'
TAG="v0.1.0"

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok()  { printf '  ok  %s\n' "$*"; }
skip() { printf '  --  %s\n' "$*"; }

say "Checking local repository"
if [ "$(git branch --show-current)" != "main" ] || [ -n "$(git status --porcelain)" ]; then
  echo "  Publish requires main with all changes committed." >&2
  exit 1
fi
EXPECTED_REMOTE="https://github.com/$REPO.git"
if [ "$(git remote get-url --push origin)" != "$EXPECTED_REMOTE" ]; then
  echo "  Expected origin push URL: $EXPECTED_REMOTE" >&2
  exit 1
fi
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  if [ "$(git rev-parse "$TAG^{commit}")" != "$(git rev-parse HEAD)" ]; then
    echo "  $TAG points to a different commit; review the release version before publishing." >&2
    exit 1
  fi
fi

say "Checking authentication"
LOGIN=$(gh api user --jq .login)
if [ "$LOGIN" != "davidpluharik-wq" ]; then
  echo "  Logged in as $LOGIN, expected davidpluharik-wq." >&2
  echo "  Run: gh auth login -h github.com" >&2
  exit 1
fi
ok "authenticated as $LOGIN"

say "Checking the repository exists"
if gh repo view "$REPO" >/dev/null 2>&1; then
  ok "repository exists"
else
  gh repo create "$REPO" --public --description "$DESCRIPTION"
  ok "created public repository $REPO"
fi

say "Pushing main"
git push -u origin main
ok "main pushed"

say "Setting repository metadata"
gh api -X PATCH "repos/$REPO" -f description="$DESCRIPTION" >/dev/null
ok "description set"
gh api -X PUT "repos/$REPO/topics" --input - <<<"$TOPICS" >/dev/null
ok "8 topics set"

say "Tagging $TAG"
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  skip "tag $TAG already exists locally"
else
  git tag -a "$TAG" -m "gatepost 0.1.0"
  ok "tagged $TAG"
fi
git push origin "$TAG"
ok "tag pushed"

say "Creating the release"
if gh release view "$TAG" -R "$REPO" >/dev/null 2>&1; then
  skip "release $TAG already exists"
else
  gh release create "$TAG" --verify-tag -R "$REPO" --title "gatepost 0.1.0" --notes-file - <<'NOTES'
First release. Zero-dependency auditor for `sshd_config` that resolves the configuration
the way `sshd` does rather than line by line.

### What it models

- First value wins per scope. A second `PermitRootLogin` is reported with the line that
  actually won, instead of being counted as a setting.
- `Match` blocks resolved for a named connection: `User`, `Group`, `Host`, `Address`,
  `LocalPort`, `All`, comma as OR, space as AND, `!` as an exclusion, `*` and `?` only.
  A matching block overrides a global line that appears **later** in the file, and
  `Match all` is an ordinary override block, not a return to global scope.
- `Include` expanded in place, glob matches in lexical order, relative paths anchored at
  `/etc/ssh` as documented, with missing files, loops and depth reported.
- A directive table generated from OpenSSH 10.6p2: defaults, value kinds, closed enums,
  and which keywords are legal inside `Match`. Regenerate it with `tools/gen_schema.py`.
- Sixteen policy rules over the resolved values: root login, empty passwords, password and
  keyboard-interactive authentication, PAM, weak algorithms, forwarding, TUN/TAP,
  `StrictModes`, `.rhosts`, `PermitUserEnvironment`, timing, logging, principals.

`--root` audits a staged image without reading anything outside it. `--context` evaluates
`Match` blocks for a real connection, and `--user-db` supplies group membership so a CI
run does not depend on the build host. Undecidable blocks are reported as undecided, never
guessed.

### Verified against the daemon

`scripts/compare_sshd.py` compares every resolved keyword with `sshd -T -C`:

```
120 config/context pairs, 7440 value comparisons, 0 mismatched, 7 rejected configs checked
```

Two modelling bugs were found this way and are fixed in 0.1.0: `ListenAddress` and
`HostKey` accumulate rather than being first-wins, and `Match all` overrides the global
value instead of resetting to global scope.

### Install

```console
git clone https://github.com/davidpluharik-wq/gatepost.git
cd gatepost
python -m pip install .
gatepost audit /etc/ssh/sshd_config
```

Python 3.9+. No third-party runtime dependencies. 205 tests, MIT licensed.
NOTES
  ok "release published"
fi

say "Done"
printf '  repo     https://github.com/%s\n' "$REPO"
printf '  release  https://github.com/%s/releases/tag/%s\n' "$REPO" "$TAG"
printf '  actions  https://github.com/%s/actions\n' "$REPO"
cat <<'NEXT'

Next: wait for CI to finish on Python 3.9, 3.11, 3.13 and 3.14. Once it is green,
add this line under the first heading in README.md and commit:

  [![CI](https://github.com/davidpluharik-wq/gatepost/actions/workflows/ci.yml/badge.svg)](https://github.com/davidpluharik-wq/gatepost/actions/workflows/ci.yml)

Only add the badge if the run passed; a red badge is worse than no badge.
NEXT
