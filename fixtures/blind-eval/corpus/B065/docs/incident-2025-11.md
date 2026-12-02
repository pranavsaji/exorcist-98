# Postmortem: leaked token (2025-11-03)

A developer accidentally committed a token shaped like `ghp_xxxxEXAMPLExxxx`.
We rotated it within 20 minutes and added gitleaks to pre-commit. This document
records the timeline and action items. No live credentials are included.
