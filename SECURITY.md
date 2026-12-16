# Security Policy

## Supported versions

The latest release line gets security fixes. 1.0.0 changes no existing
behaviour, so upgrading from 0.8.x is a drop-in step; to give teams time to
move, 0.8.x keeps getting security fixes (and only security fixes) alongside
1.0.x. When the next minor release after 1.0 ships, the oldest supported line
stops getting them.

| Version | Supported |
|---|---|
| 1.0.x | yes |
| 0.8.x | security fixes only |
| < 0.8 | no |

## Reporting a vulnerability

If you find a vulnerability in cloudg itself (credential handling, report
rendering, the way scanner output is parsed, the MCP server, anything else),
please report it privately:

* GitHub (preferred): use "Report a vulnerability" under the Security tab of
  this repository. Private vulnerability reporting keeps the report and the
  fix in one private advisory until it is published.
* Email: the address listed for the maintainer on
  [PyPI](https://pypi.org/project/cloudg/), if you cannot use GitHub.

Please do not open a public issue or pull request for a vulnerability.

Include a description, steps to reproduce, and the version or commit you
tested. A proof of concept helps a lot, but a clear description is enough to
start.

## What happens after you report

cloudg is maintained by one person, so these are targets, not guarantees. I
will tell you if one is going to slip.

| Step | Target |
|---|---|
| Acknowledgement | within 3 business days |
| Initial assessment (confirmed or not, and a severity) | within 7 days |
| Fix released, high or critical severity | within 30 days |
| Fix released, medium or low severity | within 90 days |

Disclosure is coordinated. I work on the fix in a private advisory, you can
follow along and test it there, and the advisory is published together with
the release that fixes the issue. Please keep the details private until then,
or until we agree on a date if the fix takes longer than planned.

Fixes are published as
[GitHub Security Advisories](https://github.com/morpheuslord/cloudg/security/advisories)
on this repository. For anything with real impact I request a CVE through
GitHub's CNA, so the advisory also shows up in Dependabot alerts and the OSV
database that pip-audit reads. Reporters are credited in the advisory unless
they would rather not be.

## Published advisories

Fixed issues are listed, with the releases they affect and what to do
before upgrading, on the
[security advisories page](https://morpheuslord.github.io/cloudg/security-advisories/).

## Verifying releases

Releases are built and published by the `publish.yml` workflow in this
repository, not from a laptop.

* PyPI: the `cloudg` package is uploaded with trusted publishing (OpenID
  Connect between GitHub Actions and PyPI), so there is no long-lived PyPI
  token to steal. Each file carries a PyPI attestation that ties it to this
  repository and workflow. PyPI shows it under the file's provenance details.
* Container image: from 0.8.0 on, `ghcr.io/morpheuslord/cloudg` is signed
  with cosign in keyless mode and carries an SBOM and SLSA build provenance.
  0.7.1 and earlier images are not signed. To check a signature:

```bash
cosign verify ghcr.io/morpheuslord/cloudg:<version> \
  --certificate-identity-regexp 'https://github.com/morpheuslord/cloudg/.github/workflows/publish.yml@.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

* Release files: from 1.0.1 on, every GitHub release carries the wheel and
  sdist, each with a cosign keyless signature bundle (`.sigstore.json`) made
  by the same workflow. To check one:

```bash
cosign verify-blob cloudg-<version>-py3-none-any.whl \
  --bundle cloudg-<version>-py3-none-any.whl.sigstore.json \
  --certificate-identity-regexp 'https://github.com/morpheuslord/cloudg/.github/workflows/publish.yml@.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Scope notes

cloudg is a read-only auditing tool, but it handles sensitive material by
nature: cloud credentials, inventory data, and security findings. Reports and
findings files are written unencrypted to the output directory, so treat
`./reports` as sensitive. Issues about leaking credentials into logs, reports,
or exported files are firmly in scope and taken seriously.

Findings that cloudg reports about *your* cloud environment are not
vulnerabilities in cloudg. For false positives or missed checks, open a
regular bug report instead.
