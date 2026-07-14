# Contributing to snowpick

Thanks for your interest in improving snowpick! Contributions of all kinds are
welcome — bug reports, feature requests, documentation, and code.

## Reporting bugs and requesting features

Please open an issue on GitHub. For bugs, include:

- The version of snowpick (`snowpick -version`) and your Go version.
- The exact command you ran and the output you observed.
- What you expected to happen instead.

Do **not** include real target hostnames, credentials, or sensitive data from
any system you scanned.

## Submitting changes

1. Fork the repository and create a feature branch off `main`.
2. Make your change with clear, focused commits.
3. Add or update tests. Run the full suite and ensure it passes:
   ```
   go test ./...
   go vet ./...
   gofmt -l .
   ```
4. Open a pull request describing what changed and why. A member of the
   maintaining team (see `.github/CODEOWNERS`) will review it.

## Coding guidelines

- Keep the core lean; prefer adding capabilities as modules where practical
  (see `MODULES.md`).
- Match the style of the surrounding code. Run `gofmt` before committing.
- Every new behavior should be covered by a test.

## Responsible use

snowpick is intended for authorized security testing only. Only run it against
systems you own or are explicitly authorized to assess. By contributing, you
agree your contributions are provided under the repository's MIT License.
