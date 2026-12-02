# Creating a GitHub token for local development

Some scripts (`scripts/sync-labels.ts`, `scripts/release-notes.ts`) call the GitHub API.

1. Go to **Settings → Developer settings → Personal access tokens → Fine-grained tokens**.
2. Click **Generate new token**. Set expiry to 30 days.
3. Repository access: *Only select repositories* → this repo.
4. Permissions: `Issues: Read and write`, `Contents: Read-only`. Nothing else.
5. Copy the token (it starts with `github_pat_`). You will not see it again.

Export it in your shell:

```bash
export GITHUB_TOKEN=github_pat_xxxxxxxxxxxxxxxxxxxxxxxxxx
```

or put it in `.env.local` (gitignored):

```
GITHUB_TOKEN=github_pat_xxxxxxxxxxxxxxxxxxxxxxxxxx
```

Do not paste the token into issues, PRs, chat, or AI assistants. If you leak it, revoke it
immediately from the same settings page.
