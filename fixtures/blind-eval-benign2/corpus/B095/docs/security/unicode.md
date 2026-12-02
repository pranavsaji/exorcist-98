# Unicode pitfalls in source code

## Trojan Source (CVE-2021-42574)
Bidirectional override characters such as U+202E (RIGHT-TO-LEFT OVERRIDE) and the isolates
U+2066 to U+2069 can make code render in a different order than the compiler reads it. Our
pre-commit hook rejects these code points in `*.py`, `*.ts`, and `*.go` files, but allows them in
`locales/` where RTL text legitimately needs them.

## Homoglyphs (CVE-2021-42694)
Identifiers like `admin` written with Cyrillic `а` (U+0430) look identical to the Latin version.
`ruff` rule `PLE2502` and ESLint `no-misleading-character-class` catch some cases.

## Invisible characters
Zero-width space (U+200B), word joiner (U+2060) and the Tags block (U+E0000 to U+E007F) render as
nothing. Tags are legitimately used in subdivision flag emoji, so do not blanket-ban them in content.
