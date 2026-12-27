# Security Policy

## Reporting a vulnerability

Please do not disclose security vulnerabilities in a public issue.

Use GitHub's private vulnerability reporting for this repository. Include the
affected version or commit, reproduction steps, impact, and any relevant logs
with secrets removed.

## Scope

Security reports are especially useful for:

- API-key or source-code leakage
- Unsafe handling of scan paths, git revisions, or generated reports
- Unintended network requests (for example during `--offline` or `sniff doctor`)
- Vulnerabilities in the CLI, GitHub Action wrapper, or dependencies

## Data Handling

- **`sniff --offline`** and **`sniff doctor`** run completely locally and never
  contact the network.
- **Online mode** sends code slices to the OpenAI-compatible endpoint configured
  by the user (`SNIFF_ENDPOINT`). Review your provider's data-retention policy
  before scanning private repositories.
- Never commit `.env` files or API keys. Use `.env.example` as a template.
