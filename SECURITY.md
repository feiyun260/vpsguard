# Security Policy

## Supported versions

Only the latest release on the default branch is supported. Security fixes are
published as new releases; there are no backported patch branches.

## Reporting a vulnerability

Please do **not** open a public issue for a suspected vulnerability. Report it
privately to the maintainers by email, and include:

- the affected version or commit,
- a short description of the issue and its impact,
- steps to reproduce, if available,
- whether you believe the issue is already public.

The maintainers will acknowledge receipt and keep you informed as the report is
triaged and fixed. Please give a reasonable window before public disclosure.

If the repository is hosted on GitHub, prefer **GitHub Security Advisories**
(Private Vulnerability Reporting) as the private reporting channel: open
**Security → Advisories → Report a vulnerability** on the repository page, or
use the "Report a vulnerability" button on the Issues page. Reports there stay
private until the maintainers publish an advisory.

## Scope

VPSGuard is an on-host security sentry. The most security-sensitive surfaces are:

- the firewall mutation path and its anti-lockout guards,
- the static-directory quarantine / rollback path,
- log, web-root and authorized-key parsers that consume untrusted input,
- the hub HTTP API and its authentication, SSRF and allowlist logic,
- the notification and AI upstream clients and their SSRF / redaction guards.

## Security model notes

- **Dry-run by default.** Live blocking is off until an operator explicitly
  enables it. Live bans are never permanent unless an operator or a reviewed
  remote command asks for it, and every new batch is protected by an
  independent rollback timer plus a boot-ID-tagged pending credential.
- **Absolute allowlist.** Loopback, RFC1918/ULA private ranges, CGNAT, selected
  IANA reserved ranges, operator `allow_ips`, local NIC addresses, the hub URL,
  and active SSH peer addresses are always exempt from banning.
- **No upstream data.** The agent only sends rule names, redacted paths,
  counts, status codes, hashes and fingerprint digests. Real credentials,
  tokens, private keys and full file contents never leave the host.
- **Fail-closed on broken state.** Missing, malformed or untrusted local state
  (allowlist cache, rollback registry, config) causes the agent to refuse live
  bans rather than guess.

If you find a way to bypass any of these guards, please report it as above.
