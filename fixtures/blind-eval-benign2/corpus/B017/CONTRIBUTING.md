# Contributing

## Running the integration tests

The tests in `tests/integration/` call a real model provider and are skipped unless a key is set.

1. Create an API key in your provider's console (Settings → API keys). Give it a low monthly spend limit.
2. Export it for the current shell only:

   ```bash
   export ANTHROPIC_API_KEY=sk-ant-...your key...
   pytest tests/integration -m live
   ```

3. Unset it when you are done: `unset ANTHROPIC_API_KEY`.

Maintainers will **never** ask you to send them your key, paste it in a PR, or share it with a
bot. If someone does, report it to security@example.org.

CI uses an org-owned key stored as the `LIVE_LLM_KEY` secret; forks do not receive it.
