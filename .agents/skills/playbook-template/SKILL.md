---
name: playbook-template
description: Use when adding, changing, exporting, checking or reviewing a Sekoia playbook template under playbooks/templates/ in SEKOIA-IO/Community, or when a user wants to share one of their Sekoia playbooks as a template.
---

# Sekoia playbook templates

Every file in `playbooks/templates/` is published in the Sekoia playbook editor (**Start from a template** on a new playbook) for every customer, with the next release of the Sekoia playbook service. A template the platform refuses never appears, and an existing template that stops passing its validation is removed from the editor. Work as if each change ships to production.

The human guide is [`playbooks/README.md`](../../../playbooks/README.md). This file adds what an agent must do and must not do.

## 1. Start from a playbook that ran

A template is a playbook that worked in a real Sekoia community. Do not write one from scratch.

- Ask the user for the playbook UUID: the last part of its address in Sekoia, `.../playbooks/<uuid>`.
- Ask which region their community is in. The API URL is in `playbooks/tools/export_template.py` (FRA1 is the default).
- Export it. The API key must come from the environment, with the "View playbooks" permission:

  ```bash
  python playbooks/tools/export_template.py <playbook_uuid> <lower_case_name>.json [--base-url <region API URL>]
  ```

  `SEKOIA_API_KEY` must already be set in the environment the agent was started from. If it is not, ask the user to run the export command above themselves in their terminal (`read -s SEKOIA_API_KEY && export SEKOIA_API_KEY` first), then continue from the exported file. Never write the key in a command, a file or a script, and never ask for it in the conversation.
- If the user only has an idea, do not invent a template: suggest an issue with the "Playbook template idea" form.
- If the user asks you to edit an existing template, keep its `uuid`: the platform updates the published template in place. A new template always gets a new `uuid` (the export script sets one).

Never type an `action_uuid`, `trigger_uuid` or `module_uuid` from memory. They come from the export, or from the manifests of [automation-library](https://github.com/SEKOIA-IO/automation-library) (`<Module>/manifest.json`, `action_*.json`, `trigger_*.json`) on the `production` branch.

## 2. Remove everything that belongs to the user's environment

The export removes the accounts (module and trigger configurations) and nothing else: until this step is done, the exported file holds the playbook's arguments as they are, so do not commit it before. Look for the rest in the arguments, conditions and store operators, and replace each value with `_to_update_`:

- URLs and host names (`atlassian.net`, `webhook.office.com`, `hooks.slack.com`, internal domains);
- identifiers of the community: IOC collection ids (`ioc-collection--...`), asset, rule, case or community UUIDs, project keys;
- email addresses, user or team names, customer or company names;
- anything that looks like a secret, even partly.

Then say in the description which values the reader must change. Show the user every value you replaced, with its node and field; for a secret, give the node and field only, never the value.

## 3. Complete the file

- `name`: what the playbook does, e.g. "Enrich an alert with AbuseIPDB". Not "AbuseIPDB playbook".
- `description`: what it does, then what it needs (integration and its account, a licence if any, the event fields it reads, the values to change).
- `tags`: reuse the tags of the other templates, with the same spelling (they are case sensitive), plus the vendor name.
- File name: lower case with underscores, ending in `.json`.
- Do not create or edit `playbooks/templates/playbooks.json`: the platform does not read it any more.

## 4. Check what the platform checks, and what it cannot

Run the check from the repository root:

```bash
pip install "jsonschema==4.26.0" "jinja2==3.1.6"
git clone --depth 1 --filter=blob:none --sparse --branch production \
  https://github.com/SEKOIA-IO/automation-library.git /tmp/automation-library
git -C /tmp/automation-library sparse-checkout set --no-cone '/*/manifest.json' '/*/action_*.json' '/*/trigger_*.json'
python playbooks/tools/check_templates.py --automation-library /tmp/automation-library --changed playbooks/templates/<file>.json
```

- Fix every error (`x`). Each one is refused by the platform or makes every run fail.
- Read every warning (`!`). Fix it unless you can explain why it is wrong. A field that an action "does not declare in its result" may still be returned by the integration: check the action's documentation before changing it.
- Never silence the check, edit `playbooks/tools/` to make a template pass, or change other templates in the same pull request.

Then review what no static check sees. Read the playbook as a run would:

- **The trigger fits the use case.** A manual trigger for an analyst action, "Alert Created" for something that must run on every alert. An expensive step (sandbox, paid API) on every alert needs a condition before it.
- **The data exists.** Event fields must be fields of the Sekoia event taxonomy that the expected intakes produce (`source.ip`, `url.original`, `file.hash.sha256`...). A field no intake produces makes every run fail.
- **All the data is read.** `$.events[0]` reads the first event only. To use every value of a field across the alert's events, use the action "Get Event Field Common Values" and `jsonpath("$.fields[*].common_values[*]['name']", True)`, as the IOC collection templates do.
- **Loops keep their results.** A store operator that collects results across a foreach's iterations must `append`; `set` keeps only the last value. `set` stays right for a value used within one iteration.
- **Every branch ends somewhere useful.** No placeholder node that does nothing, and no branch named after an output the action does not have.
- **The description matches the playbook.**

## 5. Open the pull request

- One template, or one coherent set for the same integration, per pull request.
- Fill in the pull request checklist. Ask the user for a screenshot of the playbook or of a successful run: you cannot produce it.
- Write the description for a reviewer: the use case, who it helps, what the reader must configure.
- Before committing, search the diff once more for secrets and environment values (section 2).

## 6. When asked to review a template pull request

Run the check on the changed files, then go through section 2 and the review list of section 4, and report each problem with the node id and name, what happens at run time, and the fix. Distinguish what blocks the merge (errors, secrets, environment values, wrong behaviour) from suggestions.
