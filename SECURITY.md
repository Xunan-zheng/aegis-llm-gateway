# Security Policy

## Scope

This repository contains an LLM application lab and a security gateway. The
gateway is designed to protect **your own** LLM deployment and API keys. It is
not a tool for attacking third-party services.

In scope:

- Authentication, quota, and audit-log bypasses in `gateway/`
- Input/output guard bypasses (prompt injection, PII, secret leakage)
- Streaming redaction boundary bugs
- Unsafe defaults in the Docker/Caddy deployment examples

Out of scope:

- Attacks against `api.deepseek.com`, vLLM, or any other third-party service
- Denial of service against public demos
- Social engineering

## Reporting

Please report vulnerabilities privately through GitHub Security Advisories
("Security" tab -> "Report a vulnerability"). Do not open a public issue with a
working exploit or a copy of a real API key.

Include:

1. Affected version/commit
2. Reproduction steps against a local mock deployment
3. Impact and suggested fix, if known

We aim to acknowledge reports within 7 days.

## Safe research rules

- Only test deployments you own or have explicit permission to test.
- Use the `mock` provider when demonstrating bypasses; never spend someone
  else's API quota.
- Red-team payloads in this repository are for **defensive evaluation**. Do not
  reuse them against services without authorization.
- If you find a real secret in logs or fixtures, do not paste it into an issue;
  report the location instead.

## Deployment notes

- Never expose the gateway without an API key and a daily quota.
- Keep `.env` at mode `600` and out of git.
- Put Caddy in front of the gateway; bind the app port to `127.0.0.1`.
- Set a global daily request limit (`GATEWAY_GLOBAL_DAILY_REQUESTS`) before
  making a demo public.
