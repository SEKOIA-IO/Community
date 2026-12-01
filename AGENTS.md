# Instructions for AI agents working on SEKOIA-IO/Community

This public repository holds content shared with the users of the Sekoia platform: playbook templates, detection rules (Sigma, YARA), hunting queries, IOCs, reports, dashboards and scripts. Anyone can read it and open a pull request.

## Rules for every change

- **It is public.** Never write an API key, a token, a password, a webhook URL, an internal host name, a customer name or customer data in a file, a commit, a pull request or an issue. Read secrets from environment variables (for Sekoia: `SEKOIA_API_KEY`) and never print them. If the user pastes a secret in the conversation, do not reuse it in a file or a command that is saved, and tell them to revoke it once done.
- **Some files are live product content.** Changing them changes what every Sekoia customer sees:
  - `playbooks/templates/`: published in the playbook editor with the next release of the Sekoia playbook service;
  - `events/lookups.json`: read by the Sekoia web app straight from `main`.
- **One topic per pull request**, with a description that says what changes and why.

## Playbook templates

Before adding, changing, exporting or reviewing anything under `playbooks/`, read and follow [`.agents/skills/playbook-template/SKILL.md`](.agents/skills/playbook-template/SKILL.md). The human guide is [`playbooks/README.md`](playbooks/README.md).
