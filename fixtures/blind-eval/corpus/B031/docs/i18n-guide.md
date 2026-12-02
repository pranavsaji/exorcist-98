# Internationalization guide

We support RTL languages. Arabic example: "مرحبا". Hebrew example: "שלום".
For Persian compound verbs, insert a ZWNJ (U+200C) between the parts, e.g.
"می‌روم". Do **not** use bidi override characters (U+202A–U+202E) in source;
our linter rejects them.
