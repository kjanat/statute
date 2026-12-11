# Go image mirror

The nightly workflow mirrors the Go tag pinned in `e2e/Dockerfile` and the newest
stable version for that same image variant from the upstream listing. Keeping that
newer tag in GHCR lets Renovate discover it. The scan does not copy unrelated
variants, prereleases or Windows images. Matching destination tags are skipped
after comparing the exact raw manifest digest, including multi-platform indexes.

Dispatch on `master` with `tags` for specific tags or with neither input for the
nightly selection. Sources are tried in order, defaulting to Public ECR and then
Docker Hub. Copy failover preserves the already-resolved digest; a different
manifest from another source cannot replace it.

For the full archive, manually dispatch with **backfill** enabled and leave
`tags` empty. The first run saves a sorted snapshot; subsequent dispatches with
the same source and destination restore the remaining list from the latest
checkpoint artifact. Each run attempts at most 50 tags and stops starting
copies after eight minutes. Failed tags remain queued behind untouched tags,
and the workflow saves progress even when a tag fails. Artifacts expire after
30 days. If a runner is killed before upload or the artifact expires, completed
copies are still safe: the digest comparison skips them on the next pass.

The mirror keeps all platform manifests and uses Skopeo's `--all` and
`--preserve-digests`. A successful copy prints the digest-pinned `FROM` line and
adds it to the Actions summary. The workflow never changes the Dockerfile pin.

For local use with Docker, PowerShell and an authenticated `gh` CLI:

```powershell
. ./scripts/sync-go-images.ps1
Sync-GoImage '1.27.3-bookworm', '1.27.3-alpine'
Sync-GoImage -Checkpoint ./go-image-checkpoint.json
```

The workflow publishes only from `kjanat/statute` on `master`. The GHCR package
must grant this repository write access. Credentials are passed through stdin
and an auth file in a temporary directory, removed after the run. The checkpoint
contains only pending tag names.
