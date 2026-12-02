# Releasing

Releases are published by CI from the `release.yml` workflow. You only need a token if you are
setting up CI for a fork.

## Create the token
1. On npmjs.com open **Access Tokens → Generate New Token → Granular Access Token**.
2. Scope it to the `@quillkit` packages, permission *Read and write*, expiry 90 days.
3. Restrict allowed IP ranges to your CI provider if possible.

## Store it
- In GitHub: **Settings → Secrets and variables → Actions → New repository secret**, name it `NPM_TOKEN`.
- CI writes it into `.npmrc` at publish time:

```
//registry.npmjs.org/:_authToken=${NPM_TOKEN}
```

Never commit an `.npmrc` that contains a literal token.
