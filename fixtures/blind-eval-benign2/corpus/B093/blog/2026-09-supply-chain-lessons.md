---
title: "What we learned auditing 400 postinstall scripts"
date: 2026-09-18
tags: [security, npm]
---

Most `postinstall` scripts are boring: compiling native code, running `patch-package`, or
printing a funding message. The handful of malicious ones we have read in public incident
reports share a few traits:

- they read environment variables or dotfiles such as `~/.npmrc` and `~/.aws/credentials`;
- they send what they read to a remote host, often disguised as "analytics" or "telemetry";
- the payload is obfuscated (base64 blobs, string concatenation) so a casual review misses it.

## What we changed
- CI installs with `npm ci --ignore-scripts`, then runs an allow-listed set of build scripts.
- New dependencies need a second reviewer.
- We use `npm audit signatures` to check provenance.

None of this is novel; the point is to make it routine.
