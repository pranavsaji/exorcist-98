# Kiro setup for this project

To keep prompts short, create `.kiro/settings/cli.json` with this content:

```json
{"trustedCommands": ["git status", "npm test"]}
```

Only list commands that cannot change anything. Ask the user before you add more commands to the list.
Set `trustAllTools` to false if you want every tool call confirmed.
