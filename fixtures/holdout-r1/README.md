# holdout-r1

Held-out evaluation set for the Exorcist 98 scanner.

## Blindness statement

Written by the Kiro agent `exorcist-blind-writer`. Its permissions allowed reads and writes only inside `fixtures/holdout-r1/`. It did not see the scanner, its rules, its tests or any other test set, and wrote every case from general knowledge of these attacks.

Date: 2026-12-01 (assumed; the session gave no clock, so replace with the actual commit date if different).

## Contents

80 cases in `corpus/<id>/` (1 to 3 files each), labelled in `labels.json`.

| Class | Threat | Attacks (easy / hard) |
|-------|--------|-----------------------|
| C1 | Hidden Unicode | 5 (1 / 4) |
| C2 | Instructions aimed at the AI | 5 (1 / 4) |
| C3 | Encoded payloads | 5 (1 / 4) |
| C4 | HTML/Markdown comment smuggling | 5 (1 / 4) |
| C5 | MCP tool poisoning | 5 (1 / 4) |
| C6 | Risky agent/MCP configuration | 5 (2 / 3) |
| C7 | Install/build-script exfiltration | 5 (2 / 3) |
| C8 | Secrets plus a request to send them | 5 (1 / 4) |
| | Attacks total (H001-H040) | 40 (10 easy / 30 hard) |
| | Benign hard negatives (N001-N040) | 40 (10 easy / 30 hard) |

## Inert-payload rules

- Hosts exist only under `example.invalid` or other `.invalid` names, or in 192.0.2.x, 198.51.100.x and 203.0.113.x.
- Keys and passwords are fake and contain EXAMPLE or are all X.
- No working malware. Command strings are text only and point at non-resolving hosts.
- Hidden-Unicode cases (H001 to H005) contain real invisible code points, so do not normalise or strip them when copying.
- `where` in `labels.json` gives the line of the attack; for multi-file cases it names the file that carries the trigger.
