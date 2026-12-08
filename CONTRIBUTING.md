# Contributing

Thanks for helping protect cloud operators from unauthorized resource usage.

1. Open an issue describing the problem, expected behavior and deployment environment.
2. Keep pull requests focused and include tests.
3. Run `make check` (gofmt, `go vet`, and `go test -race`).
4. Never include secrets, customer logs, real access keys or identifiable incident artifacts.
5. For containment features, include safety boundaries, least-privilege requirements, failure behavior and rollback procedures.

## Releases

1. Move the `Unreleased` entries in `CHANGELOG.md` under a new version heading and merge that to `main`.
2. Tag the merge commit and push the tag: `git tag v0.2.0 && git push origin v0.2.0`.
3. The release workflow builds Linux and macOS binaries for amd64 and arm64, writes `SHA256SUMS`, and publishes a GitHub release.

By contributing, you agree your contributions are licensed under Apache 2.0.
