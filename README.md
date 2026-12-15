# gatepost

[![CI](https://github.com/davidpluharik-wq/gatepost/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/davidpluharik-wq/gatepost/actions/workflows/ci.yml)

Audit an OpenSSH server configuration the way `sshd` reads it: the first value wins,
`Match` blocks are resolved for a specific connection, and `Include` is expanded in place.

gatepost is one command with no runtime dependencies. Point it at a file, or at an entire
staged root filesystem, and it tells you what the daemon would actually do -- including
the lines that look like they matter and do not.

```console
$ gatepost audit /etc/ssh/sshd_config --root examples/root --context user=backup,addr=10.1.2.3
gatepost 0.1.0  sshd_config audit
config  /etc/ssh/sshd_config
root    examples/root
schema  OpenSSH 10.6p2, 106 directives, 60 allowed inside Match
read    40 lines, 2 include(s), 2 Match block(s)
scope   backup @10.1.2.3

HIGH  password-authentication  /etc/ssh/sshd_config:32  backup @10.1.2.3
      password authentication is enabled
      A password can be guessed over the network, and users reuse passwords. Key-based
      authentication is not exposed to credential stuffing. UsePAM is yes, so PAM
      account and lockout rules apply.
      fix set PasswordAuthentication no once every account that needs access has a key

LOW  no-client-keepalive      /etc/ssh/sshd_config:25  backup @10.1.2.3
      idle sessions are never probed
      ClientAliveInterval 0 keeps a session open until TCP notices the peer is gone,
      which can take hours and holds a slot the whole time.
      fix set ClientAliveInterval 300 and ClientAliveCountMax 2

LOW  unrestricted-principals  -  backup @10.1.2.3
      every local account may authenticate
      No AllowUsers, AllowGroups, DenyUsers or DenyGroups entry restricts which
      accounts this daemon accepts, so a service account with a shell is reachable.
      fix add an AllowGroups entry naming the groups that may log in

INFO  shadowed-value           /etc/ssh/sshd_config:13  config
      PermitRootLogin here is ignored
      sshd keeps the first PermitRootLogin in global scope, so this line never takes
      effect; the winning value is at /etc/ssh/sshd_config.d/99-hardening.conf:1.
      fix delete this line, or keep only the value at /etc/ssh/sshd_config.d/99-hardening.conf:1

INFO  shadowed-value           /etc/ssh/sshd_config:15  config
      MaxAuthTries here is ignored
      sshd keeps the first MaxAuthTries in global scope, so this line never takes
      effect; the winning value is at /etc/ssh/sshd_config.d/99-hardening.conf:2.
      fix delete this line, or keep only the value at /etc/ssh/sshd_config.d/99-hardening.conf:2

INFO  shadowed-value           /etc/ssh/sshd_config:19  config
      PasswordAuthentication here is ignored
      sshd keeps the first PasswordAuthentication in global scope, so this line never
      takes effect; the winning value is at
      /etc/ssh/sshd_config.d/50-cloud-init.conf:2.
      fix delete this line, or keep only the value at /etc/ssh/sshd_config.d/50-cloud-init.conf:2

6 findings   1 high, 2 low, 3 info
```

Both halves of that report are the point. The `PasswordAuthentication no` on line 19 of
`sshd_config` is ignored because cloud-init wrote `yes` into an earlier drop-in, and
`PermitRootLogin yes` on line 13 loses to `99-hardening.conf`. Separately, the `backup`
connection matches `Match User backup` on line 32, so its password setting comes from
inside the block and `AllowTcpForwarding` is already `no`.

## Why not `sshd -T` or a grep

`sshd -T` is the ground truth, and gatepost is checked against it (see below). It is also
awkward to use as a review tool: it needs the daemon and a host key, it answers for one
connection at a time, and it prints values without an opinion about them.

Grepping for `PasswordAuthentication` is worse than either. It cannot know that the first
occurrence wins, that a `Match` block overrides a global line that comes later, that an
`Include` above the line it just read replaces the value, or that `Match all` is an
ordinary block rather than a return to global scope.

## What it checks

File level, before any policy:

- directives sshd does not know, and directives it refuses inside `Match`
- values it rejects: `maybe` for a boolean, `two` for an integer, an unknown `LogLevel`
- lines that are silently ignored because the keyword was already set in that scope
- `Include` problems: missing files, include loops, nesting too deep
- `Match` lines sshd would refuse, and address patterns that parse but never match

Per connection:

- `PermitRootLogin yes`, empty passwords, and a configuration with no working auth method
- password authentication, and `KbdInteractiveAuthentication yes` under `UsePAM yes`,
  which keeps the password path open even after `PasswordAuthentication no`
- `UsePAM no` while passwords are accepted, so PAM's lockout and account policy are skipped
- weak ciphers, MACs, key exchange, host key and public key algorithms
- forwarding, TUN/TAP, gateway ports and X11
- `StrictModes`, host-based auth with `.rhosts`, `PermitUserEnvironment`
- `LoginGraceTime`, `MaxAuthTries`, `ClientAliveInterval`, `LogLevel`
- no `AllowUsers`/`AllowGroups` restriction, absolute `AuthorizedKeysFile`, and
  `AuthenticationMethods` that still admits a password

Each finding names the file and line that decides the value, explains the risk in two
sentences, and gives the edit to make. Nothing is reported unless the evidence is in the
file or in a documented OpenSSH default.

## Install

Python 3.9 or newer, no third-party packages.

```console
git clone https://github.com/davidpluharik-wq/gatepost.git
cd gatepost
python -m pip install .
gatepost --version
```

Or install the command straight from the repository with pipx:

```console
pipx install git+https://github.com/davidpluharik-wq/gatepost.git
```

## Usage

`gatepost audit [config]` defaults to `/etc/ssh/sshd_config`.

```console
$ gatepost audit examples/before.conf
gatepost 0.1.0  sshd_config audit
config  examples/before.conf
root    /
schema  OpenSSH 10.6p2, 106 directives, 60 allowed inside Match
read    26 lines, 0 include(s), 0 Match block(s)
scope   global

CRIT  root-login-password      examples/before.conf:10  global
      root can log in with a password
      PermitRootLogin yes accepts a password for the root account from every address
      this block covers. That is the account every credential-stuffing attempt tries
      first.
      fix set PermitRootLogin prohibit-password

HIGH  password-authentication  examples/before.conf:16  global
      password authentication is enabled
      A password can be guessed over the network, and users reuse passwords. Key-based
      authentication is not exposed to credential stuffing. UsePAM is yes, so PAM
      account and lockout rules apply.
      fix set PasswordAuthentication no once every account that needs access has a key

MED  forwarding-open          examples/before.conf:21  global
      TCP forwarding is unrestricted
      AllowTcpForwarding is yes and PermitOpen is unset, so any authenticated account
      can use this host as a pivot to reach address:port pairs the account itself
      cannot log in to.
      fix set AllowTcpForwarding no, or keep it and add PermitOpen host:port entries

LOW  no-client-keepalive      examples/before.conf:22  global
      idle sessions are never probed
      ClientAliveInterval 0 keeps a session open until TCP notices the peer is gone,
      which can take hours and holds a slot the whole time.
      fix set ClientAliveInterval 300 and ClientAliveCountMax 2

LOW  unrestricted-principals  -  global
      every local account may authenticate
      No AllowUsers, AllowGroups, DenyUsers or DenyGroups entry restricts which
      accounts this daemon accepts, so a service account with a shell is reachable.
      fix add an AllowGroups entry naming the groups that may log in

LOW  x11-forwarding           examples/before.conf:19  global
      X11 forwarding is enabled
      The X11 proxy is a large attack surface and an X11 client can read the user's
      display. Server-side graphical sessions are rare now.
      fix set X11Forwarding no

6 findings   1 crit, 1 high, 1 med, 3 low
```

A configuration that is already in good shape says so:

```console
$ gatepost audit examples/hardened.conf
gatepost 0.1.0  sshd_config audit
config  examples/hardened.conf
root    /
schema  OpenSSH 10.6p2, 106 directives, 60 allowed inside Match
read    27 lines, 0 include(s), 0 Match block(s)
scope   global

no findings
```

Exit code is `0` when nothing at or above `--fail-on` (default `high`) was found, and `1`
when something was, so the command drops into CI unchanged. `--fail-on never` always
exits `0`; `--fail-on info` turns every note into a failure.

### Connection contexts

`Match` blocks depend on who is connecting from where. Pass the connection the way
`sshd -C` describes it, and repeat the flag for more than one:

```console
gatepost audit --context user=backup,addr=10.1.2.3 --context user=alice,lport=2222
```

Without `--context`, gatepost evaluates the file with no connection facts, which is
exactly what `sshd -T` does without `-C`: only `Match all` applies. The report says how
many blocks were skipped for that reason.

`Group` criteria need group membership. On a live host the system database is read; for a
container or a CI job, supply it explicitly so the answer does not depend on the build
machine:

```console
gatepost audit --context user=backup --user-db examples/user-groups.json
```

A block that depends on a group lookup that cannot be made is reported as undecided
rather than guessed.

### Auditing an image

```console
gatepost audit /etc/ssh/sshd_config --root /mnt/image
```

Every absolute path in the file is read inside `--root`, so nothing outside the image is
opened. Relative `Include` paths are anchored at `/etc/ssh`, as `man 5 sshd_config`
specifies.

### Reviewing a change

```console
$ gatepost diff examples/before.conf examples/hardened.conf
gatepost 0.1.0  config diff
old   examples/before.conf
new   examples/hardened.conf

context  global
  addressfamily                    any -> inet
      old  examples/before.conf:3  global
      new  examples/hardened.conf:2  global
  allowagentforwarding             yes -> no
      old  default  default
...
```

`diff` compares the effective values, not the text, so a line that moved or a drop-in that
took over shows up as the change it really is. `--fail-on-new` exits `1` only when the
candidate introduces a finding the baseline did not have.

### Machine readable output

`--json` works on both subcommands and is stable enough to post-process:

```console
gatepost audit --json | jq '.counts'
gatepost diff old.conf new.conf --json --fail-on-new
```

The audit payload carries the parsed file shape, every configured value per context with
its source line, all findings, and counts per severity.

### The directive table

The schema behind the checks is data, not code, and it can be inspected:

```console
$ gatepost schema port
port
  default      22
  kind         count
  inside Match no
```

`gatepost schema` prints all of it: default value, value kind, and whether the keyword is
accepted inside `Match`.

## Verified against the daemon

`scripts/compare_sshd.py` runs the corpus against `sshd -T -C` and compares the resolved
value of every keyword the two agree on:

```
120 config/context pairs, 7440 value comparisons, 0 mismatched, 7 rejected configs checked
```

The corpus covers defaults, duplicate globals, `Match` before and after globals, `Match
all`, two matching blocks, address negation, user wildcards, comma/space criteria,
`key=value` spelling, quoted values, time suffixes and four `Include` layouts. The
rejected corpus checks that every configuration sshd refuses also produces a `HIGH`
finding here. Two bugs in this tool's own model were found this way: `ListenAddress` and
`HostKey` accumulate instead of being first-wins, and `Match all` overrides the global
value instead of returning to global scope.

The oracle version is printed when the script runs. The table is a snapshot of one
release, so defaults are only compared against the release it came from; on any other
version the script compares configured values only and prints a note saying so, because
defaults legitimately change between releases. CI installs the distribution's
`openssh-server` and runs exactly that weaker check, so a version bump cannot turn the job
red for no reason. On a host without `sshd`, the unit tests still cover every rule but the
differential check is skipped.

## Scope

Modeled: first-wins per scope, `Match` as a conjunction of criteria with comma-separated
patterns and `!` exclusions (a `!` match vetoes the criterion wherever it appears),
`*`/`?` wildcards only, CIDR addresses, `LocalPort`, `All`, accumulating keywords,
lexical `Include` order, relative includes under `/etc/ssh`, `#` only at the start of a
line or after whitespace, quoted arguments, `Key=Value` and `Key = Value`, case-insensitive
keywords, `1h30m` time values, and the value validation sshd performs.

Deliberately not modeled, rather than guessed:

- `Match Host` and `Match Address` use the facts you pass in; no DNS is performed.
- `%h`, `%u` and `~` tokens are not expanded, so path checks stay textual.
- `AuthorizedKeysCommand`, certificates and `TrustedUserCAKeys` are reported as
  configuration, not evaluated as trust decisions.
- Downstream patches vary by distribution. Directives from Debian and Ubuntu builds are
  accepted without a default so a Debian host does not look broken; a build that does not
  know them will still reject the line.
- The schema is generated from one OpenSSH release. `gatepost schema` shows exactly which
  directives are known, and an unknown one is reported as such.

## Development

```console
python -m unittest discover -s tests -t .    # 205 tests
python scripts/compare_sshd.py               # differential check against sshd
python scripts/check_readme.py               # README output drift
ruff check . && ruff format --check .
```

`tools/gen_schema.py` regenerates `gatepost/_schema_data.py` from an installed OpenSSH;
`--check` fails when the committed table is stale.

The package targets Python 3.9, and CI runs 3.9, 3.11, 3.13 and 3.14. `tests/test_compat.py`
parses every module with the 3.9 grammar and rejects standard-library calls that arrived
later, so a newer interpreter on a development machine cannot drift past the floor
silently.

## License

MIT. See [LICENSE](LICENSE).
