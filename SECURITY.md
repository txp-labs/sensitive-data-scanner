# Security policy

This scanner runs inside customers' cloud accounts and looks for sensitive data,
so we treat security reports as our highest priority.

## Reporting a vulnerability

**Please do not open a public issue, discussion or pull request.**

Report it privately through GitHub:
**Security** tab → **Report a vulnerability** (private vulnerability reporting
is enabled on this repository).

Include what you found, how to reproduce it, and the version or commit affected.
We are especially interested in anything that could:

- cause a detected value (a card number, an SSN and the like) to appear in
  results, logs or errors;
- let the scanner read or write outside the stores it has been granted;
- let anyone other than the release signer publish code the scanner will run.

## What to expect

- We acknowledge a report within 3 business days.
- We give an initial assessment within 10 business days.
- We coordinate disclosure with you, and credit you if you wish once a fix is
  released.

## Supported versions

Until 1.0, only the latest release receives security fixes.

## Known and waiting for a fix

These advisories apply to the container images of **0.7.2**. They are in
packages of the images' base system, Debian 13 (trixie), and Debian has not
released a fix for them there. Last checked against Debian: **2027-01-01**.

| Advisory | Package | Severity | Images | Debian 13 |
|---|---|---|---|---|
| [CVE-2026-146837](https://security-tracker.debian.org/tracker/CVE-2026-146837) | glibc | High | All five | No fix released |
| [CVE-2026-146838](https://security-tracker.debian.org/tracker/CVE-2026-146838) | glibc | High | All five | No fix released |
| [CVE-2026-76642](https://security-tracker.debian.org/tracker/CVE-2026-76642) | util-linux | High | All five | No fix released |
| [CVE-2026-78408](https://security-tracker.debian.org/tracker/CVE-2026-78408) | util-linux | High | All five | No fix released |
| [CVE-2026-78409](https://security-tracker.debian.org/tracker/CVE-2026-78409) | util-linux | High | All five | No fix released |
| [CVE-2026-78410](https://security-tracker.debian.org/tracker/CVE-2026-78410) | util-linux | High | All five | No fix released |

- **Images:** all five means the Lambda, databases, Azure, Google Cloud and
  SaaS images. The list comes from Amazon Inspector's scan of the Lambda
  image, which also gave the severity. The other four carry the same versions
  of both packages, by their published SBOMs. The Lambda zip contains neither.
- **Does the scanner use the affected part?**
  - util-linux: the advisories are in its `mount` and `nsenter` tools. The
    scanner's own code starts no other program. What its dependencies do is
    not assessed.
  - glibc: not assessed.
- **What happens next:** when Debian releases a fix, we rebuild the images,
  publish a release and take the line off this list.

The list covers advisories rated critical or high. No critical one was open in
that scan.
