# Playbook templates

The templates in [`templates/`](templates/) appear in the Sekoia playbook editor, under **Start from a template** on a new playbook, for every customer in every region. They are the fastest way to share a playbook that works: an enrichment, a notification, a response to a type of alert.

A template merged on `main` is published with the next release of the Sekoia playbook service. Removing a file removes the template from the editor. Playbooks already created from it keep their own copy and are not affected.

## Contribute a template

1. **Build and run the playbook in your Sekoia community.** A template that never ran is not accepted.
2. **Export it into this repository.** The UUID of the playbook is the last part of its address in Sekoia (`.../playbooks/<uuid>`).

   ```bash
   SEKOIA_API_KEY=<key> python playbooks/tools/export_template.py <playbook_uuid> enrich_alert_with_example.json
   ```

   The API key needs the **View playbooks** permission. Outside FRA1, add `--base-url` with the API URL of your region (listed in the script and in the [API documentation](https://docs.sekoia.io/developer/api/)). The script removes the accounts of your community (module and trigger configurations), as Sekoia does when it turns a playbook into a template, and gives the file a new UUID.
3. **Complete the file.** Write the description, add tags, and replace every value specific to your environment (URL, project key, IOC collection...) with `_to_update_`.
4. **Check it.**

   ```bash
   pip install "jsonschema==4.26.0" "jinja2==3.1.6"
   git clone --depth 1 --filter=blob:none --sparse --branch production \
     https://github.com/SEKOIA-IO/automation-library.git /tmp/automation-library
   git -C /tmp/automation-library sparse-checkout set --no-cone '/*/manifest.json' '/*/action_*.json' '/*/trigger_*.json'
   python playbooks/tools/check_templates.py --automation-library /tmp/automation-library
   ```
5. **Open a pull request** and fill in the checklist. The same check runs on the pull request.

Working with an AI coding agent? It finds its instructions in [`AGENTS.md`](../AGENTS.md) and [`.agents/skills/playbook-template`](../.agents/skills/playbook-template/SKILL.md): the same steps, plus what it must never do (write a secret, invent identifiers, silence the check).

Not ready to build it? [Open an idea](https://github.com/SEKOIA-IO/Community/issues/new?template=playbook-template-request.yml): someone else may pick it up.

## What makes a good template

- **One use case, named by what it does.** "Enrich an alert with AbuseIPDB", not "AbuseIPDB playbook".
- **A description that says what it does and what it needs**: the integration and its account, a licence if any, the event fields it reads.
- **Published actions only.** Every action and trigger must exist on the `production` branch of [automation-library](https://github.com/SEKOIA-IO/automation-library). If your integration is not released yet, open the template pull request after its release.
- **Event fields that exist.** Read fields of the Sekoia event taxonomy (`source.ip`, `url.original`, `file.hash.sha256`...). A field no intake produces makes every run fail.
- **Nothing private.** No account, API key, URL or name from your environment. Mark what the reader must change with `_to_update_` and say so in the description.
- **Tags readers filter on.** Reuse existing tags, start them with a capital letter, and add the vendor name (e.g. `Alerts`, `Enrichment`, `Jira`).

## What the check verifies

Errors block the merge. They are what the platform refuses when it loads the template, or what makes every run fail:

- the file is valid JSON with a `uuid` (unique in the repository), a `name` and `nodes`;
- no node carries a module or trigger configuration;
- node ids are plain numbers, and every output leads to a node that exists;
- every action and trigger exists in automation-library (or is built into the platform, see [`tools/builtin_catalogue.json`](tools/builtin_catalogue.json)), with its own module;
- the arguments of each action match its definition, required arguments included (a Jinja value such as `{{ node.1.uuid }}` is accepted for any type);
- operators are well formed, Jinja is valid, and every `node.N` a field reads exists.

Warnings do not block: empty description, unreachable node, a branch that matches no case or no output of its action, a field read from a node that its action does not declare in its result (`node.1.first_seen` instead of `first_seen_at`), tag spelling. In a pull request, only the files it touches are reported in detail: a problem already on `main` in another file is summed up in one line and does not block it.

The check is a pre-flight. The platform runs its own validation when it loads the templates.

## Review

Pull requests on `playbooks/` are reviewed by the Sekoia playbook team. Reviewers look at what the check cannot see: does the playbook do what its description says, for a real use case?

## Change or remove a template

Open a pull request on the file. Keep its `uuid`: the platform updates the published template in place. A file that no longer passes the platform validation is removed from the editor at the next deployment, which is why the check runs on every change.
