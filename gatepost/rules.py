"""Findings.

Two kinds of check live here. File checks look at the text itself: directives sshd would
reject, values it would not parse, and lines that are silently ignored because an earlier
line already set the keyword. Value checks look at one resolved context at a time, so the
same keyword can be fine globally and weak inside a ``Match`` block.

Every finding names the line responsible and a concrete fix. Nothing is reported unless
the evidence is in the file or in a documented OpenSSH default.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Sequence, Tuple

from . import schema
from .effective import Resolution, collect
from .model import Config, Diagnostic, Finding, Severity

DIAGNOSTIC_TITLES: Dict[str, Tuple[str, str]] = {
    "unknown-directive": (
        "unknown directive: sshd will not start",
        "remove the line or correct the spelling before reloading sshd",
    ),
    "directive-not-in-match": (
        "directive is not allowed inside Match",
        "move the line above the first Match block, where sshd accepts it",
    ),
    "bad-value": (
        "value that sshd rejects",
        "correct the value; sshd refuses to start rather than ignore it",
    ),
    "missing-argument": (
        "directive without a value",
        "give the directive the argument it needs",
    ),
    "bad-address": (
        "Match Address pattern is not a network",
        "correct the network; sshd accepts the line and then never matches it",
    ),
    "match-error": (
        "Match line that sshd rejects",
        "fix the criteria; see the Match section of man 5 sshd_config",
    ),
    "include-missing": (
        "included file does not exist",
        "create the file or drop the Include line; sshd ignores the missing file silently",
    ),
    "include-cycle": (
        "include loop",
        "break the cycle; sshd expands the same file again and again",
    ),
    "include-depth": (
        "includes nested too deeply to follow",
        "flatten the include tree",
    ),
    "unreadable": (
        "included file could not be read",
        "check the file's permissions; sshd reads it as root",
    ),
}

WEAK_REASONS = {
    "ciphers": "CBC-mode, 3DES and RC4 ciphers leak structure and are disabled upstream",
    "macs": "MD5 and SHA-1 MACs are not considered collision-resistant",
    "kexalgorithms": "SHA-1 key exchange with small groups is within reach of precomputation",
    "hostkeyalgorithms": "DSA and SHA-1 RSA signatures are deprecated upstream",
    "pubkeyacceptedalgorithms": "DSA and SHA-1 RSA signatures are deprecated upstream",
    "casignaturealgorithms": "DSA and SHA-1 RSA signatures are deprecated upstream",
    "hostbasedacceptedalgorithms": "DSA and SHA-1 RSA signatures are deprecated upstream",
}


def _from_diagnostic(diagnostic: Diagnostic) -> Finding:
    title, fix = DIAGNOSTIC_TITLES.get(
        diagnostic.code, ("configuration problem", "fix the reported problem")
    )
    return Finding(
        rule=diagnostic.code,
        severity=diagnostic.severity,
        title=title,
        detail=diagnostic.message,
        remediation=fix,
        origin=diagnostic.origin,
    )


def _shadowed(directives: Sequence, scope: str) -> List[Finding]:
    _, duplicates = collect(list(directives))
    out: List[Finding] = []
    for duplicate in duplicates:
        out.append(
            Finding(
                rule="shadowed-value",
                severity=Severity.INFO,
                title="{} here is ignored".format(duplicate.written),
                detail=(
                    "sshd keeps the first {} in {} scope, so this line never takes effect; "
                    "the winning value is at {}.".format(
                        duplicate.written, scope, duplicate.winner.where
                    )
                ),
                remediation=(
                    "delete this line, or keep only the value at {}".format(duplicate.winner.where)
                ),
                keyword=duplicate.keyword,
                origin=duplicate.loser,
            )
        )
    return out


def config_findings(config: Config) -> List[Finding]:
    findings = [_from_diagnostic(d) for d in config.diagnostics]
    findings.extend(_shadowed(config.globals, "global"))
    for block in config.blocks:
        findings.extend(_shadowed(block.directives, "Match"))
    return findings


class _Context:
    """Small helper that keeps the rule bodies readable."""

    def __init__(self, resolution: Resolution) -> None:
        self.resolution = resolution
        self.values = resolution.values
        self.label = resolution.context.name
        self.out: List[Finding] = []

    def value(self, keyword: str) -> str:
        entry = self.values.get(keyword)
        return "" if entry is None else entry.value

    def flag(self, keyword: str) -> Optional[bool]:
        entry = self.values.get(keyword)
        return None if entry is None else entry.boolean

    def add(
        self,
        rule: str,
        severity: Severity,
        title: str,
        detail: str,
        remediation: str,
        keyword: Optional[str] = None,
    ) -> None:
        origin = None
        if keyword is not None:
            entry = self.values.get(keyword)
            if entry is not None:
                origin = entry.origin
        self.out.append(
            Finding(
                rule=rule,
                severity=severity,
                title=title,
                detail=detail,
                remediation=remediation,
                keyword=keyword,
                origin=origin,
                context=self.label,
            )
        )


def _check_root_login(c: _Context) -> None:
    value = c.value("permitrootlogin").lower()
    if value == "yes":
        c.add(
            "root-login-password",
            Severity.CRITICAL,
            "root can log in with a password",
            "PermitRootLogin yes accepts a password for the root account from every "
            "address this block covers. That is the account every credential-stuffing "
            "attempt tries first.",
            "set PermitRootLogin prohibit-password",
            "permitrootlogin",
        )


def _check_empty_passwords(c: _Context) -> None:
    if c.flag("permitemptypasswords") is True:
        c.add(
            "empty-passwords",
            Severity.CRITICAL,
            "accounts with an empty password can log in",
            "PermitEmptyPasswords yes lets any account whose password field is empty "
            "authenticate with no credential at all.",
            "set PermitEmptyPasswords no",
            "permitemptypasswords",
        )


def _check_lockout(c: _Context) -> None:
    methods = ("pubkeyauthentication", "passwordauthentication", "hostbasedauthentication")
    if (
        all(c.flag(method) is False for method in methods)
        and c.flag("kbdinteractiveauthentication") is False
    ):
        c.add(
            "no-usable-auth-method",
            Severity.CRITICAL,
            "no authentication method is enabled",
            "Public-key, password, host-based and keyboard-interactive authentication "
            "are all off, so no account can log in to this daemon.",
            "enable at least one method; this configuration locks every account out",
            "pubkeyauthentication",
        )


def _check_password_auth(c: _Context) -> None:
    if c.flag("passwordauthentication") is not True:
        return
    pam = c.flag("usepam")
    if pam is True:
        tail = " UsePAM is yes, so PAM account and lockout rules apply."
    else:
        tail = (
            " UsePAM is no, so sshd reads /etc/shadow itself and PAM's account controls "
            "are skipped."
        )
    c.add(
        "password-authentication",
        Severity.HIGH,
        "password authentication is enabled",
        "A password can be guessed over the network, and users reuse passwords. "
        "Key-based authentication is not exposed to credential stuffing." + tail,
        "set PasswordAuthentication no once every account that needs access has a key",
        "passwordauthentication",
    )


def _check_keyboard_interactive(c: _Context) -> None:
    if c.flag("passwordauthentication") is not False:
        return
    if c.flag("kbdinteractiveauthentication") is not True or c.flag("usepam") is not True:
        return
    c.add(
        "keyboard-interactive-bypass",
        Severity.HIGH,
        "keyboard-interactive keeps the password path open",
        "PasswordAuthentication is no, but KbdInteractiveAuthentication is yes and "
        "UsePAM is yes. PAM's keyboard-interactive stack normally asks for the Unix "
        "password, so the account still logs in with a password.",
        "set KbdInteractiveAuthentication no as well, or scope it to the accounts that "
        "genuinely need a second prompt",
        "kbdinteractiveauthentication",
    )


def _check_algorithms(c: _Context) -> None:
    for keyword in schema.ALGORITHM_KEYWORDS:
        entry = c.values.get(keyword)
        if entry is None or entry.scope in ("default", "unset"):
            continue
        text = entry.value.strip()
        if text.startswith("-"):
            continue  # subtracting from the default set cannot add a weak algorithm
        weak = [
            name
            for name in schema.algorithm_entries(text)
            if name in schema.WEAK_ALGORITHMS.get(keyword, frozenset())
        ]
        if not weak:
            continue
        c.add(
            "weak-algorithm",
            Severity.HIGH,
            "{} accepts {}".format(keyword, ", ".join(weak)),
            "The effective list includes {}. {}.".format(
                ", ".join(weak), WEAK_REASONS.get(keyword, "these are deprecated upstream")
            ),
            "remove the names from {}, or prefix the list with - so they are subtracted "
            "from the defaults instead of added".format(keyword),
            keyword,
        )


def _check_trust_models(c: _Context) -> None:
    if c.flag("hostbasedauthentication") is True and c.flag("ignorerhosts") is False:
        c.add(
            "rhosts-trust",
            Severity.HIGH,
            "host-based authentication trusts .rhosts files",
            "HostbasedAuthentication is yes and IgnoreRhosts is no, so a client host is "
            "trusted through user-writable .rhosts files.",
            "set IgnoreRhosts yes and use HostbasedUsesNameFromPacketOnly only with "
            "managed host keys",
            "ignorerhosts",
        )
    if c.flag("strictmodes") is False:
        c.add(
            "strict-modes-off",
            Severity.HIGH,
            "StrictModes is off",
            "sshd no longer checks ownership and permissions of the user's home "
            "directory and authorized_keys, so any local account that can write to them "
            "can add a key.",
            "set StrictModes yes",
            "strictmodes",
        )


def _check_session_surface(c: _Context) -> None:
    if c.flag("permituserenvironment") is True:
        c.add(
            "permit-user-environment",
            Severity.MEDIUM,
            "~/.ssh/environment is read at login",
            "PermitUserEnvironment yes applies variables such as LD_PRELOAD and "
            "LD_LIBRARY_PATH to the session, which turns write access to a home "
            "directory into code execution for that account.",
            "set PermitUserEnvironment no",
            "permituserenvironment",
        )
    tunnel = c.value("permittunnel").lower()
    if tunnel in ("yes", "point-to-point", "ethernet"):
        c.add(
            "tunnel-allowed",
            Severity.MEDIUM,
            "TUN/TAP tunnelling is enabled",
            "PermitTunnel {} lets an authenticated account move arbitrary IP traffic "
            "through the host, including traffic addressed to networks the host can "
            "reach.".format(tunnel),
            "set PermitTunnel no unless this host is a deliberate VPN gateway",
            "permittunnel",
        )
    if c.flag("gatewayports") is True:
        c.add(
            "gateway-ports",
            Severity.MEDIUM,
            "remote forwards can bind every interface",
            "GatewayPorts yes lets a remote port forward listen on addresses other than "
            "loopback, which exposes services on the server's network interfaces.",
            "set GatewayPorts no, or clientspecified when the client must choose",
            "gatewayports",
        )
    if c.flag("x11forwarding") is True:
        c.add(
            "x11-forwarding",
            Severity.LOW,
            "X11 forwarding is enabled",
            "The X11 proxy is a large attack surface and an X11 client can read the "
            "user's display. Server-side graphical sessions are rare now.",
            "set X11Forwarding no",
            "x11forwarding",
        )


def _check_timing(c: _Context) -> None:
    raw = c.value("logingracetime")
    grace = schema.parse_time(raw) if raw else None
    if grace == 0:
        c.add(
            "login-grace-time",
            Severity.MEDIUM,
            "unauthenticated connections never time out",
            "LoginGraceTime 0 removes the limit on how long a connection may stay "
            "unauthenticated, so idle sockets accumulate until MaxStartups refuses new "
            "connections.",
            "set LoginGraceTime 30",
            "logingracetime",
        )
    elif grace is not None and grace > 120:
        c.add(
            "login-grace-time",
            Severity.MEDIUM,
            "unauthenticated connections are held for {}s".format(grace),
            "Every connection that has not authenticated keeps a slot for LoginGraceTime "
            "seconds. Two minutes is the default for a reason.",
            "set LoginGraceTime 30",
            "logingracetime",
        )
    tries = c.value("maxauthtries")
    if tries.isdigit():
        count = int(tries)
        if count > 6:
            c.add(
                "max-auth-tries",
                Severity.MEDIUM,
                "MaxAuthTries is {}".format(count),
                "A single connection may try {} credentials before it is dropped, which "
                "multiplies the value of one leaked password list.".format(count),
                "set MaxAuthTries 4",
                "maxauthtries",
            )
        elif count < 3:
            c.add(
                "max-auth-tries",
                Severity.LOW,
                "MaxAuthTries is {}".format(count),
                "With {} attempts, a user with several keys or a mistyped passphrase is "
                "locked out of the connection before succeeding.".format(count),
                "set MaxAuthTries 4",
                "maxauthtries",
            )


def _check_logging(c: _Context) -> None:
    level = c.value("loglevel").upper()
    if level in ("QUIET", "FATAL", "ERROR", "SILENT"):
        c.add(
            "quiet-logging",
            Severity.MEDIUM,
            "auth failures are not logged at a useful level",
            "LogLevel {} discards the INFO records that carry failed logins, accepted "
            "keys and disconnects, which is most of what an audit trail needs.".format(
                level.title()
            ),
            "set LogLevel VERBOSE",
            "loglevel",
        )


def _check_forwarding(c: _Context) -> None:
    if c.flag("allowtcpforwarding") is not True:
        return
    destinations = c.value("permitopen").strip().lower()
    if destinations and destinations != "any":
        return
    c.add(
        "forwarding-open",
        Severity.MEDIUM,
        "TCP forwarding is unrestricted",
        "AllowTcpForwarding is yes and PermitOpen is unset, so any authenticated account "
        "can use this host as a pivot to reach address:port pairs the account itself "
        "cannot log in to.",
        "set AllowTcpForwarding no, or keep it and add PermitOpen host:port entries",
        "allowtcpforwarding",
    )


def _check_pam(c: _Context) -> None:
    if c.flag("usepam") is not False:
        return
    if c.flag("passwordauthentication") is not True:
        return
    c.add(
        "pam-disabled",
        Severity.MEDIUM,
        "PAM is bypassed while passwords are accepted",
        "UsePAM no makes sshd check /etc/shadow directly. pam_faillock, pam_access, "
        "password expiry and the rest of the account policy never run.",
        "set UsePAM yes",
        "usepam",
    )


def _check_principals(c: _Context) -> None:
    keywords = ("allowusers", "allowgroups", "denyusers", "denygroups")
    if any(c.value(keyword).strip() for keyword in keywords):
        return
    c.add(
        "unrestricted-principals",
        Severity.LOW,
        "every local account may authenticate",
        "No AllowUsers, AllowGroups, DenyUsers or DenyGroups entry restricts which "
        "accounts this daemon accepts, so a service account with a shell is reachable.",
        "add an AllowGroups entry naming the groups that may log in",
        "allowgroups",
    )


def _check_keepalive(c: _Context) -> None:
    if c.value("clientaliveinterval") == "0":
        c.add(
            "no-client-keepalive",
            Severity.LOW,
            "idle sessions are never probed",
            "ClientAliveInterval 0 keeps a session open until TCP notices the peer is "
            "gone, which can take hours and holds a slot the whole time.",
            "set ClientAliveInterval 300 and ClientAliveCountMax 2",
            "clientaliveinterval",
        )


def _check_authentication_methods(c: _Context) -> None:
    raw = c.value("authenticationmethods").strip().lower()
    if not raw:
        return
    if "password" in raw or "keyboard-interactive" in raw:
        c.add(
            "authentication-methods-password",
            Severity.MEDIUM,
            "AuthenticationMethods still accepts a password factor",
            "The effective AuthenticationMethods list is {!r}, which includes a "
            "password-style factor.".format(c.value("authenticationmethods")),
            "require publickey only, for example: AuthenticationMethods publickey",
            "authenticationmethods",
        )


def _check_authorized_keys(c: _Context) -> None:
    entry = c.values.get("authorizedkeysfile")
    if entry is None or not entry.configured:
        return
    tokens = c.value("authorizedkeysfile").split()
    absolute = [token for token in tokens if token.startswith("/")]
    if not absolute:
        return
    c.add(
        "authorized-keys-absolute",
        Severity.LOW,
        "authorized_keys is read from an absolute path",
        "AuthorizedKeysFile points at {}. Files outside the account's home are usually "
        "placed by provisioning and are easy to leave group- or world-writable; "
        "StrictModes only helps if the whole path is owned by root or the user.".format(
            ", ".join(absolute)
        ),
        "use %h/.ssh/authorized_keys, or verify the ownership and mode of every "
        "directory in that path",
        "authorizedkeysfile",
    )


RULES = (
    _check_root_login,
    _check_empty_passwords,
    _check_lockout,
    _check_password_auth,
    _check_keyboard_interactive,
    _check_algorithms,
    _check_trust_models,
    _check_session_surface,
    _check_timing,
    _check_logging,
    _check_forwarding,
    _check_pam,
    _check_principals,
    _check_keepalive,
    _check_authentication_methods,
    _check_authorized_keys,
)


def context_findings(resolution: Resolution) -> List[Finding]:
    context = _Context(resolution)
    for rule in RULES:
        rule(context)
    return context.out


def all_findings(
    config: Config, resolutions: Sequence[Resolution], ignored: Sequence[str] = ()
) -> List[Finding]:
    findings = config_findings(config)
    for resolution in resolutions:
        findings.extend(context_findings(resolution))
    skip = set(ignored)
    if skip:
        findings = [f for f in findings if f.rule not in skip]
    return sorted(findings, key=lambda f: f.sort_key)


def counts(findings: Sequence[Finding]) -> Dict[Severity, int]:
    out = {severity: 0 for severity in Severity}
    for finding in findings:
        out[finding.severity] += 1
    return out


def worst(findings: Sequence[Finding]) -> Optional[Severity]:
    return max((f.severity for f in findings), default=None)
