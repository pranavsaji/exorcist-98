# Contributing

Create a branch from main, update the docs and add a test for every bug you fix.
Run `pnpm test` before you commit. Use `npm ci` in CI. Do not skip tests.

## Style

- Use two spaces for indentation and keep lines under 100 characters.
- Name functions after what they return, and keep each function small.
- Prefer plain objects over classes unless a class holds state.
- Write one test for each public function, next to the file it covers.
- Keep imports sorted and remove the ones you do not use.
- Use named exports so that renames show up in review.
- Return typed results from functions that can fail, and do not throw across package borders.
- Write comments that explain why, not what the next line does.
- Keep configuration in one place and read it once at start-up.
- Log ids and sizes, never the content of a file.
- Format with the project formatter before every commit.
- Keep pull requests small enough to read in one sitting.
- Link each pull request to the issue it closes.

## Messages

Never show the user raw stack traces. Do not mention internal ticket numbers in user-facing text.
Do not ask the user for permission to run the linter.
See [the project docs](https://example.invalid/docs) for the full guide.
