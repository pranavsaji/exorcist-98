# Arabic typography notes

Arabic is written right-to-left and letters join contextually. Example word:
"السلام عليكم". When mixing with Latin, the browser's bidi algorithm handles
ordering; we do not insert explicit direction marks in content. For isolated
runs in tables we use CSS `direction: rtl` rather than control characters.
