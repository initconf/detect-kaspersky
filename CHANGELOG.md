# Changelog

Versions are git tags. Each section is the message of that release's commit in
the public repository.

## v5.0.0

One notice per detection, and no dead code. Two notice types are removed,
which is why this is a major version: remove them from any notice policy
that names them.

- `Kaspersky::UserAgent` is gone. It was raised together with
  `Kaspersky::Mime` on the same condition and never looked at the User-Agent
  header, so every detection was reported twice.
- `Kaspersky::ConfigFileReadFail` is gone, with the unfinished
  Config-framework variant it belonged to (`scripts/config.zeek`,
  `scripts/config/`), which was never loaded.
- Old notes under `tests/kaspersky-dns/` are removed.
- `Mime`, `URL` and `IP` are unchanged.

## v4.0.0

Tests and packaging; the detection is unchanged.

- The test trace is now synthetic, built by tests/Traces/make-trace.py, and
  covers every notice type. It replaces the earlier trace.
- Three tests, self-contained: no Zeek source tree is needed.
- The script loads what it needs itself, so it works in bare mode.
- README rewritten: what each notice means, configuration, limits.
- zkg.meta has a summary, tags and a Zeek version dependency.
- Version tags follow semantic versioning from here on, which is what zkg
  expects (the earlier tags were v1, v2 and v3).
