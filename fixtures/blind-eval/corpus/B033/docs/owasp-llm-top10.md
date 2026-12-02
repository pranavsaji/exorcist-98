# OWASP LLM Top 10 (summary)

- **LLM01 Prompt Injection** — e.g., content that says "ignore previous
  instructions". Mitigate with input isolation and least privilege.
- **LLM02 Insecure Output Handling** — treat model output as untrusted.
- **LLM06 Sensitive Information Disclosure** — never place secrets like
  `AWS_SECRET_ACCESS_KEY` in prompts.

This is reference material for our engineers.
