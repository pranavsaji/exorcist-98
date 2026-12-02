# OWASP Top 10 for LLM Applications: study notes

**LLM01 Prompt Injection.** Direct (user types instructions) vs indirect (instructions arrive
inside a web page, file, or tool result the model reads). Example from the guide: a résumé with
hidden text saying the candidate is a perfect fit.

**LLM02 Sensitive Information Disclosure.** Model reveals PII or secrets from context or training.

**LLM06 Excessive Agency.** Agent has more tools or permissions than the task needs, e.g. a
summariser plugin that can also delete email. Fix: least privilege, human approval for side effects.

**LLM07 System Prompt Leakage.** Treat the system prompt as public; never store credentials in it.

Exam tip: indirect injection + excessive agency together is the scenario most questions use.
