# Deploying the standup bot

1. Create a Slack app at api.slack.com/apps (from manifest: `slack/manifest.yml`).
2. Install it to the workspace. Copy the **Bot User OAuth Token** (`xoxb-...`) and the **Signing Secret**.
3. Store both in Vault, not in the repo:

   ```bash
   vault kv put secret/standup-bot slack_bot_token="xoxb-..." slack_signing_secret="..."
   ```

4. The Helm chart reads them through the Vault agent injector (`values.yaml → vault.role: standup-bot`).
5. To rotate: regenerate in Slack, `vault kv put` the new value, then `kubectl rollout restart deploy/standup-bot`.
