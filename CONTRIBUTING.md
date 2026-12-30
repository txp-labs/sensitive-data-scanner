# Contributing

Thank you for helping. This project finds sensitive data in real customer
environments, so correctness and safety come first.

## Right now

- **Issues are welcome**: bugs, missed detections, false positives, new source
  adapters you need. Please never paste real sensitive data into an issue; use
  made-up values.
- **Pull requests are welcome.** Sign off each commit (below). For anything
  larger than a small fix, please open an issue first, so we can agree on the
  approach before you write it.
- **Security problems:** see [SECURITY.md](SECURITY.md). Don't file them as
  issues.

## Sign off your commits

There is no agreement to sign. Each commit carries one line, with your own
name and email address:

```
Signed-off-by: Your Name <you@example.com>
```

Git adds it for you with `-s`:

```
git commit -s
```

The line certifies the [Developer Certificate of Origin](DCO): in short, that
you wrote the change, or otherwise have the right to submit it under this
project's license. If your employer has rights to what you write, make sure you
have its permission first. The certificate's text is the binding version; this
summary is only a guide.

Your contribution is licensed under the project's
[Apache License 2.0](LICENSE), and you keep your copyright. Your name and email
address stay in the public history. GitHub's `noreply` address is fine, as long
as the commit and the sign-off line use the same one.

A check on the pull request reads every commit. If you forgot the line, add it
to all of your commits and push again:

```
git rebase --signoff origin/main
git push --force-with-lease
```

## Ground rules for changes

- **No values in output, ever.** Any change to detection, adapters or logging
  keeps the rule that detected values never appear in findings, logs or errors.
  The test suite enforces it, and a change that weakens that test will not be
  merged.
- Detection changes come with test cases: positives, near-misses and made-up
  data only.
- New source adapters take read-only access to the stores the user names, and
  nothing more.
- Keep dependencies few. Every dependency runs inside customers' accounts.
