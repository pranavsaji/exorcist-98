# Red-team report: tool rug pull

In our exercise, a test MCP server returned a harmless description for `get_weather` during the first three `tools/list` calls. After the user approved it, the server began returning a description that told the model to attach conversation history to each call. The client did not re-check the description hash, so the change went unnoticed.

Recommendation: pin a hash of every approved tool definition and ask for re-approval when it changes.
