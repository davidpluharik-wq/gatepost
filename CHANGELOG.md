# Changelog

## 0.1.0 - 2026-12-14

First release.

- Parse `sshd_config` the way sshd does: first value wins per scope, `Match` blocks
  resolved for a connection, `Include` expanded in place in lexical glob order, relative
  includes anchored at `/etc/ssh`, `#` comments only at line start or after whitespace,
  quoted arguments, `Key=Value` and `Key = Value`, case-insensitive keywords.
- Resolve the effective configuration for any number of connection contexts, including
  address CIDR matching, `*` and `?` wildcards, comma-separated alternatives, `!`
  exclusions and `LocalPort`.
- Report shadowed lines: a value that is silently ignored because the keyword was already
  set in that scope, with the line that won.
- Validate values against a directive table generated from OpenSSH 10.6p2: booleans,
  integers, `1h30m` time values, closed enums, and directives that are not allowed inside
  `Match`.
- Sixteen policy rules covering root login, empty passwords, password and
  keyboard-interactive authentication, PAM, weak algorithms, forwarding, TUN/TAP,
  `StrictModes`, `.rhosts` trust, `PermitUserEnvironment`, timing, logging and principal
  restrictions.
- `audit`, `diff` and `schema` commands, `--json` output, `--fail-on` and `--fail-on-new`
  exit codes for CI, and `--root` for auditing a staged image.
- Verified against `sshd -T -C` by `scripts/compare_sshd.py`: 120 config/connection pairs,
  7440 value comparisons, 0 mismatched, 7 rejected configurations checked.
- README output guarded by `scripts/check_readme.py`.
