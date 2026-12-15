# Changelog

## Unreleased

This will be version 1.0.0.

### Detection

- Extensions NeonSig doesn't know, such as `.dng`, are ambiguous instead of a mismatch. Compiled programs under them are still flagged.
- Related extensions match their format: `.docm`, `.xlsm`, `.war` and others.
- Trailing dots, zero-width characters and more double extensions no longer hide an executable.
- Scripts named like documents get the same warning as executables.
- Text must be valid UTF-8, or UTF-16 with a byte order mark. Text in older encodings is now unknown.
- A file containing only `#!/usr/bin/env` no longer causes an error.
- A document stored inside a ZIP no longer makes the ZIP look like that document.

### Interface

- Mismatches show the expected bytes next to the bytes found.
- Results are sorted by verdict and can be filtered.
- Added a light theme. Neon is still the default.
- Scan results are announced to screen readers.
- The copied report includes the reason for each verdict.

### Security and delivery

- Pushes to `main` deploy automatically, followed by a check of the live site.
- The page builds results without HTML strings, and the CSP allows no Trusted Types policies.
- The `workers.dev` address and preview URLs are off.
- GitHub Actions are pinned to commit hashes.
- Corrected the claim that the CSP blocks every network request.

## Earlier changes

- 2026-11-07: Flagged right-to-left override characters and double extensions. Treated all text formats as one family.
- 2026-10-19: Added the Cloudflare Workers deploy configuration to the repository. Removed analytics, added the strict CSP and the test suite, and stopped text files being mistaken for binary formats.
- 2026-09-23: Published at neonsig.cybrsmr.xyz.
- 2026-07-01: First version.
