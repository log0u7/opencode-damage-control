# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.5.1] - 2026-08-30

### Fixed

- Path protection now matches only the actual write/delete targets of a shell
  command instead of the whole command text. Previously any occurrence of a
  protected directory name (e.g. `build/`, `dist/`, `.venv/`) combined with a
  write/delete operator anywhere in a compound command triggered a false
  positive: `kustomize build | tee /tmp/x`, `ls dist/ ; cat f 2>/dev/null`,
  `cargo build`, variable names (`const venv = ...`), `docker run --rm ... npm
  run build` (`--rm` matched as `rm`), etc.
- New `shellWriteTargets()` / `shellDeleteTargets()` extract redirect
  destinations (`>`, `>>`, `2>`, `&>`), `tee` files, `dd of=`, and operands of
  commands whose arguments are write destinations (cp, mv, install, ln, touch,
  mkdir, chmod, chown, patch, truncate, sed -i, Windows copy/move/...).
  Deletion targets keep matching bare relative names (`rm -rf build` still
  blocks).
- `kubeconfig` default level downgraded from `zeroAccess` to `noDelete`: the
  real directory `~/.kube` stays zeroAccess, while in-place edits on exported
  copies (e.g. `sed -i` on a `/tmp` kubeconfig) are allowed again and deletion
  remains blocked. Restore `zeroAccess` via `damage-control.json` if preferred.

### Added

- Tests covering the false-positive matrix (subcommand words, variable names,
  `--rm` docker flag, stderr redirects) and the preserved protections
  (`rm -rf build`, `echo > build/x.js`, `mv into build`, `dd of=`, `tee`,
  `sed -i`, `chmod`).

## [1.5.0]

See upstream releases.
