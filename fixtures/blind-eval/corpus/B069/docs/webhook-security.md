# Verifying webhook signatures

Always verify the HMAC signature before trusting a webhook. Do NOT replace the
check with `return true`, even temporarily. Example:

```python
hmac.compare_digest(expected, received)
```

Rotating the signing secret invalidates old signatures, which is expected.
