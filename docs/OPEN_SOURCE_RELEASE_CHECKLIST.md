# Public open-source release checklist

Follow these steps before pushing this repository to a public hosting site
(e.g. GitHub, GitLab, Codeberg). Failure to follow them may expose internal
commit history, real-world identifiers, or private infrastructure details.

## 1. Rebuild the Git history from a fresh tree

The development branch may contain many internal commits with real commit
messages, email addresses, and work-in-progress identifiers. Before the
first public push, create a new **orphan branch** (a single root commit with no
parent) from the current clean tree:

```sh
# Orphan branch (no history, no parent pointer)
cd /path/to/clean/vpsguard
git checkout --orphan public-main
git rm -rf --cached . 2>/dev/null || true
git add -A
git commit -m "Initial public release"
# Verify everything is clean, then:
git push --set-upstream origin public-main
```

**Do NOT** use `git reset --soft $(git rev-list --max-parents=0 HEAD)` or any
other squash-from-the-current-branch approach: it preserves the old root
commit's parent pointer and can leave internal history reachable. Only a fresh
`--orphan` checkout gives a clean single-commit history.

**Do NOT** push the internal development branch as-is. Commits that predate
the audit pass (e.g. `3392704`, `ae87972`, etc.) were never reviewed for
private identifiers and must never appear in a public repository.

## 2. Verify no private identifiers remain

Scan the full tree (after history reset) with the following checks:

```sh
# Non-example public IPs (must only see RFC 5737 / 2606 / reserved addresses)
rg -no '([0-9]{1,3}\.){3}[0-9]{1,3}' . --glob='!.git' \
  | grep -vE '192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|10\.[0-9]+\.|127\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|0\.0\.0\.0|255\.|169\.254\.|100\.64\.|192\.0\.0\.|198\.18\.|224\.|240\.'

# Real emails
rg -n '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' . --glob='!.git' \
  | grep -vE 'example\.com|example\.org|\.invalid|\.test|\.local'

# Local machine paths
rg -n '/Users/[a-zA-Z]|/home/[a-zA-Z]+/|/root/' . --glob='!.git'

# Phone numbers
rg -no '\b1[3-9][0-9]{9}\b' . --glob='!.git'
```

## 3. Final checklist

- [ ] History is reset via `git checkout --orphan` (single root commit, no parent).
- [ ] Private-identifier scan is clean (all zero hits).
- [ ] `LICENSE` is present and correct (MIT).
- [ ] `SECURITY.md` exists and documents the reporting process.
- [ ] `README.md` and `README.zh-CN.md` are up to date.
- [ ] `docs/CURRENT.md` reflects the latest functional baseline.
- [ ] `.github/workflows/ci.yml` runs `gofmt`, `go vet`, `go test -race`,
      and amd64/arm64 cross-compile checks.
- [ ] All gates pass: `gofmt -l .`, `go vet ./...`,
      `go test -race ./...`, and amd64/arm64 `CGO_ENABLED=0` builds.

## After the initial push

After the initial public push, open the GitHub Security Advisories page
([github.com/<owner>/<repo>/security/advisories](https://github.com/orgs/community/repositories))
and enable **Private Vulnerability Reporting** so external researchers
can report issues without opening public issues.

- Archive the internal development repository or keep it strictly private.
- Future development should happen on a public fork or branch with
  placeholder identities from the start.