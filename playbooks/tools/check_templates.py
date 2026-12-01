#!/usr/bin/env python3
"""Check the playbook templates of this repository before they reach the Sekoia platform.

Every template merged on `main` is loaded into every Sekoia region at the next deployment of the
playbook service. The platform skips a template it refuses, and removes it if it was already
published. This script runs the same checks earlier, on the pull request.

Errors fail the check. They are what the platform refuses, or what makes every run of the
template fail. Warnings point at things to fix without blocking the merge.

Usage:
    python playbooks/tools/check_templates.py --automation-library <path> [--changed FILE ...]

    --automation-library  A checkout of SEKOIA-IO/automation-library (branch `production`).
                          Only the JSON manifests are read.
    --changed             The template files a pull request touches. Only they are reported in detail;
                          errors in other files are summed up and never block the pull request.
    --base                The git ref a pull request targets (e.g. origin/main): --changed is read from git.

Requires Python 3.11+, `jsonschema` and `jinja2`.
"""

from __future__ import annotations

import argparse
import difflib
import functools
import json
import os
import re
import subprocess
import sys
import uuid as uuidlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from jinja2 import Environment, TemplateSyntaxError
from jinja2.lexer import TOKEN_BLOCK_BEGIN, TOKEN_BLOCK_END, TOKEN_VARIABLE_BEGIN, TOKEN_VARIABLE_END
from jsonschema.exceptions import ValidationError
from jsonschema.validators import Draft202012Validator, extend

ROOT = Path(__file__).resolve().parents[2]
TEMPLATES_DIR = ROOT / "playbooks" / "templates"
BUILTIN_FILE = Path(__file__).resolve().parent / "builtin_catalogue.json"
# Files of this folder that are not templates (the platform skips them too)
NOT_TEMPLATES = {"playbooks.json", "template.json"}

# The accounts of a community, removed by the platform when it turns a playbook into a template
CONFIGURATION_KEYS = (
    "module_configuration_uuid",
    "module_configuration_uuids",
    "trigger_configuration_uuid",
    "trigger_configuration_uuids",
)
OPERATOR_SUBTYPES = {"condition", "store", "foreach", "all", "any", "subplaybook", "return", "ask"}
COMPARISONS = {"==", "!=", "<", "<=", ">", ">=", "in", "not in", "range"}
STORE_TYPES = {"set", "append", "unset", "remove"}
# Fields of a node the engine renders with Jinja
RENDERED_FIELDS = ("arguments", "cases", "modifications", "items", "title", "message", "result_template")

JINJA = Environment()
# The first field read from a node's result: node.1.short_id, node.1['short_id'], node[1].short_id
NODE_FIELD = re.compile(
    r"\bnode\s*(?:\.\s*(\d+)|\[\s*['\"]?(\d+)['\"]?\s*\])\s*(?:\.\s*([A-Za-z_]\w*)|\[\s*['\"]([^'\"]+)['\"]\s*\])"
)
DICT_METHODS = {"get", "keys", "items", "values"}
NODE_REF = re.compile(r"\bnode\s*(?:\.\s*(\d+)\b|\[\s*(\d+)\s*\]|\[\s*['\"](\d+)['\"]\s*\])")


# --------------------------------------------------------------------------- findings


@dataclass
class Report:
    errors: dict[str, list[str]] = field(default_factory=dict)
    warnings: dict[str, list[str]] = field(default_factory=dict)

    def error(self, file: str, message: str) -> None:
        if message not in self.errors.setdefault(file, []):
            self.errors[file].append(message)

    def warning(self, file: str, message: str) -> None:
        if message not in self.warnings.setdefault(file, []):
            self.warnings[file].append(message)


# --------------------------------------------------------------------------- catalogue


@dataclass
class Item:
    uuid: str
    name: str
    module_uuid: str
    module_name: str
    arguments: dict | None = None
    outputs: set[str] | None = None
    #: The top-level fields of the result, when the manifest declares them
    results: set[str] | None = None


@dataclass
class Catalogue:
    actions: dict[str, Item] = field(default_factory=dict)
    triggers: dict[str, Item] = field(default_factory=dict)


def load_catalogue(library: Path) -> Catalogue:
    catalogue = Catalogue()
    for manifest_path in sorted(library.glob("*/manifest.json")):
        try:
            module = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        module_uuid, module_name = module.get("uuid"), module.get("name", manifest_path.parent.name)
        for kind, target in (("action", catalogue.actions), ("trigger", catalogue.triggers)):
            for path in sorted(manifest_path.parent.glob(f"{kind}_*.json")):
                try:
                    item = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if not item.get("uuid"):
                    continue
                outputs = item.get("outputs")
                target[item["uuid"]] = Item(
                    uuid=item["uuid"],
                    name=item.get("name", path.stem),
                    module_uuid=module_uuid,
                    module_name=module_name,
                    arguments=item.get("arguments") if kind == "action" else None,
                    outputs=set(outputs) if isinstance(outputs, dict) else None,
                    results=_result_fields(item),
                )
    builtin = json.loads(BUILTIN_FILE.read_text(encoding="utf-8"))
    for module in builtin["modules"]:
        for kind, target in (("actions", catalogue.actions), ("triggers", catalogue.triggers)):
            for item in module[kind]:
                target.setdefault(item["uuid"], Item(item["uuid"], item["name"], module["uuid"], module["name"]))
    return catalogue


def _result_fields(item: dict) -> set[str] | None:
    results = item.get("results")
    if not isinstance(results, dict) or not isinstance(results.get("properties"), dict):
        return None
    if results.get("additionalProperties") is True:
        return None
    return set(results["properties"]) or None


# --------------------------------------------------------------------------- Jinja-aware JSON schema
# Same rule as the platform: a value that is a Jinja template is accepted for any type or constraint,
# because it is only known once rendered by the run.


def is_template(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        tokens = {token_type for _, token_type, _ in JINJA.lex(value)}
    except TemplateSyntaxError:
        return False
    return {TOKEN_BLOCK_BEGIN, TOKEN_BLOCK_END} <= tokens or {TOKEN_VARIABLE_BEGIN, TOKEN_VARIABLE_END} <= tokens


@functools.cache
def _template_aware_validator() -> type:
    base = Draft202012Validator
    checker = base.TYPE_CHECKER.redefine_many(
        {
            name: (lambda check: lambda c, instance: check(c, instance) or is_template(instance))(check)
            for name, check in base.TYPE_CHECKER._type_checkers.items()
        }
    )
    validators = {
        key: (
            lambda v: lambda validator, value, instance, schema: (
                iter(()) if is_template(instance) else v(validator, value, instance, schema)
            )
        )(v)
        for key, v in base.VALIDATORS.items()
    }
    return extend(base, validators=validators, type_checker=checker)


def first_argument_error(schema: dict, arguments: dict) -> ValidationError | None:
    cls = _template_aware_validator()
    try:
        cls(schema, format_checker=cls.FORMAT_CHECKER).validate(arguments)
    except ValidationError as error:
        return error
    return None


# --------------------------------------------------------------------------- checks


def strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


def targets(channel: Any) -> list[str]:
    return [str(t) for t in channel] if isinstance(channel, list) else []


def reachable(nodes: dict[str, dict]) -> set[str]:
    seen: set[str] = set()
    stack = [nid for nid, node in nodes.items() if node.get("type") == "trigger"]
    while stack:
        nid = stack.pop()
        if nid in seen or nid not in nodes:
            continue
        seen.add(nid)
        node = nodes[nid]
        outputs = node.get("outputs") if isinstance(node.get("outputs"), dict) else {}
        for channel in outputs.values():
            stack.extend(targets(channel))
        stack.extend(targets(node.get("loop")))
    return seen


def check_header(file: str, template: Any, report: Report) -> bool:
    """The fields the platform reads when it loads a template."""
    if not isinstance(template, dict):
        report.error(file, "The file must hold a JSON object.")
        return False
    value = template.get("uuid")
    if not isinstance(value, str):
        report.error(file, '"uuid" is missing. Add a new random UUID (python -c "import uuid; print(uuid.uuid4())").')
    else:
        try:
            uuidlib.UUID(value)
        except ValueError:
            report.error(file, f'"uuid" is not a valid UUID: {value!r}.')
    if not isinstance(template.get("name"), str) or not template.get("name", "").strip():
        report.error(file, '"name" is missing or empty.')
    if "description" in template and not isinstance(template["description"], str):
        report.error(file, '"description" must be a string (null is refused).')
    elif not template.get("description"):
        report.warning(file, '"description" is empty: say what the playbook does and what it needs.')
    tags = template.get("tags")
    if "tags" in template and not (isinstance(tags, list) and all(isinstance(t, str) for t in tags)):
        report.error(file, '"tags" must be a list of strings.')
    if not isinstance(template.get("nodes"), dict) or not template["nodes"]:
        report.error(file, '"nodes" must be a non-empty object.')
        return False
    return True


def check_nodes(file: str, nodes: dict, catalogue: Catalogue, report: Report) -> None:
    node_ids = set(nodes)
    reached = reachable(nodes)
    # What each action or trigger node returns, when its manifest says so
    returns: dict[str, Item] = {}
    for nid, node in nodes.items():
        if not isinstance(node, dict):
            continue
        item = (
            catalogue.actions.get(node.get("action_uuid"))
            if node.get("type") == "action"
            else catalogue.triggers.get(node.get("trigger_uuid"))
            if node.get("type") == "trigger"
            else None
        )
        if item is not None and item.results:
            returns[str(nid)] = item

    if not any(isinstance(n, dict) and n.get("type") == "trigger" for n in nodes.values()):
        report.error(file, "The playbook has no trigger.")

    for nid, node in nodes.items():
        where = f"node {nid}"
        if not isinstance(node, dict):
            report.error(file, f"{where}: must be an object.")
            continue
        where = f"node {nid} '{node.get('name', '')}'"

        if str(nid) != str(_as_int(nid)):
            report.error(file, f"{where}: node ids must be plain numbers ('{nid}' is not).")

        for key in CONFIGURATION_KEYS:
            if node.get(key):
                report.error(file, f"{where}: remove {key}. It points to an account in your community, not in the reader's.")
            elif key in node:
                report.warning(file, f"{where}: remove the empty {key} field.")

        outputs = node.get("outputs")
        if outputs is not None and not isinstance(outputs, dict):
            report.error(file, f"{where}: \"outputs\" must be an object.")
            outputs = {}
        for channel, channel_targets in (outputs or {}).items():
            missing = sorted(set(targets(channel_targets)) - node_ids)
            if missing:
                report.error(file, f"{where}: the '{channel}' output leads to nodes that do not exist: {', '.join(missing)}.")
        missing_loop = sorted(set(targets(node.get("loop"))) - node_ids)
        if missing_loop:
            report.error(file, f"{where}: the loop leads to nodes that do not exist: {', '.join(missing_loop)}.")

        if nid not in reached and node.get("type") != "trigger":
            report.warning(file, f"{where}: no trigger reaches this node, so it never runs.")

        kind = node.get("type")
        if kind == "action":
            check_action(file, where, node, catalogue, report)
        elif kind == "trigger":
            check_trigger(file, where, node, catalogue, report)
        elif kind == "operator":
            check_operator(file, where, node, report)
        else:
            report.error(file, f"{where}: unknown node type {kind!r}.")

        for name in RENDERED_FIELDS:
            for text in strings(node.get(name)):
                check_jinja(file, where, text, node_ids, report)
                check_result_fields(file, where, text, returns, report)


def _as_int(value: str) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def check_action(file: str, where: str, node: dict, catalogue: Catalogue, report: Report) -> None:
    action = catalogue.actions.get(node.get("action_uuid"))
    if action is None:
        report.error(
            file,
            f"{where}: action {node.get('action_uuid')} does not exist in automation-library (branch production). "
            "Use an action that is published, or wait for its integration to be released.",
        )
        return
    if node.get("module_uuid") != action.module_uuid:
        report.error(
            file,
            f"{where}: module_uuid {node.get('module_uuid')} is not the module of action '{action.name}' "
            f"({action.module_name}, {action.module_uuid}).",
        )
    if action.arguments:
        arguments = node.get("arguments", {})
        error = first_argument_error(action.arguments, arguments if isinstance(arguments, dict) else {})
        if error is not None:
            path = ".".join(str(p) for p in error.absolute_path)
            subject = f"argument '{path}' does not" if path else "the arguments do not"
            report.error(file, f"{where}: {subject} match action '{action.name}': {error.message}")
    if action.outputs is not None:
        declared = action.outputs | {"default", "error"}
        for channel, channel_targets in (node.get("outputs") or {}).items():
            if targets(channel_targets) and channel not in declared:
                report.warning(
                    file,
                    f"{where}: action '{action.name}' has no '{channel}' output "
                    f"(declared: {', '.join(sorted(action.outputs))}), so this branch never runs.",
                )


def check_trigger(file: str, where: str, node: dict, catalogue: Catalogue, report: Report) -> None:
    trigger = catalogue.triggers.get(node.get("trigger_uuid"))
    if trigger is None:
        report.error(file, f"{where}: trigger {node.get('trigger_uuid')} does not exist in automation-library (branch production).")
    elif node.get("module_uuid") != trigger.module_uuid:
        report.error(
            file,
            f"{where}: module_uuid {node.get('module_uuid')} is not the module of trigger '{trigger.name}' "
            f"({trigger.module_name}, {trigger.module_uuid}).",
        )


def check_operator(file: str, where: str, node: dict, report: Report) -> None:
    subtype = node.get("subtype")
    if subtype not in OPERATOR_SUBTYPES:
        report.error(file, f"{where}: unknown operator subtype {subtype!r}.")
        return
    if subtype == "condition":
        cases = node.get("cases")
        if not isinstance(cases, list):
            report.error(file, f"{where}: a condition needs a list of cases.")
            return
        names = set()
        for i, case in enumerate(cases):
            if not isinstance(case, dict) or not isinstance(case.get("name"), str):
                report.error(file, f"{where}: case {i} needs a name.")
                continue
            names.add(case["name"])
            if case.get("comparison") not in COMPARISONS:
                report.error(file, f"{where}: case '{case['name']}' has an unknown comparison {case.get('comparison')!r}.")
            for side in ("left", "right"):
                if side not in case:
                    report.error(file, f"{where}: case '{case['name']}' has no '{side}'.")
        for channel, channel_targets in (node.get("outputs") or {}).items():
            if targets(channel_targets) and channel not in names | {"else", "error"}:
                report.warning(file, f"{where}: output '{channel}' matches no case, so this branch never runs.")
    elif subtype == "store":
        for i, mod in enumerate(node.get("modifications") or []):
            if not isinstance(mod, dict) or not isinstance(mod.get("key"), str) or mod.get("type") not in STORE_TYPES:
                report.error(file, f"{where}: modification {i} needs a key and a type in {sorted(STORE_TYPES)}.")
    elif subtype == "foreach":
        if not isinstance(node.get("loop"), list):
            report.error(file, f"{where}: a foreach needs a 'loop' list.")
    elif subtype == "ask":
        if not node.get("title"):
            report.error(file, f"{where}: an ask operator needs a title.")
        if not (isinstance(node.get("choices"), list) and len(node["choices"]) == 2):
            report.error(file, f"{where}: an ask operator needs exactly two choices.")


def check_result_fields(file: str, where: str, text: str, returns: dict[str, "Item"], report: Report) -> None:
    """Warn when a field read from a node is not among the fields its action or trigger declares.

    Only a warning: some manifests do not declare every field the integration returns."""
    if "{{" not in text and "{%" not in text:
        return
    unknown: dict[str, list[str]] = {}
    for match in NODE_FIELD.finditer(text):
        ref = match.group(1) or match.group(2)
        name = match.group(3) or match.group(4)
        item = returns.get(ref)
        if item is None or name in DICT_METHODS or name in item.results:
            continue
        if name not in unknown.setdefault(ref, []):
            unknown[ref].append(name)
    for ref, names in unknown.items():
        item = returns[ref]
        hints = []
        for name in names:
            close = difflib.get_close_matches(name, sorted(item.results), n=1, cutoff=0.75)
            hints.append(f"'{name}' (did you mean '{close[0]}'?)" if close else f"'{name}'")
        report.warning(
            file,
            f"{where}: reads {', '.join(hints)} from node {ref}, which '{item.name}' does not declare in its result. "
            "Check the name: an unknown field is empty at run time. Ignore this if the integration returns it anyway.",
        )


def check_jinja(file: str, where: str, text: str, node_ids: set[str], report: Report) -> None:
    if "{{" not in text and "{%" not in text:
        return
    try:
        JINJA.parse(text)
    except TemplateSyntaxError as error:
        report.error(file, f"{where}: Jinja syntax error ({error.message}) in: {text[:80]}")
        return
    for match in NODE_REF.finditer(text):
        ref = next(g for g in match.groups() if g)
        if match.group(3):
            report.error(file, f"{where}: write node.{ref}, not {match.group(0)}. The engine reads node ids as numbers.")
        if ref not in node_ids:
            report.error(file, f"{where}: reads node {ref}, which does not exist. Every run will fail on this node.")


# --------------------------------------------------------------------------- repository-wide checks


def check_uniqueness(templates: dict[str, dict], report: Report) -> None:
    by_uuid: dict[str, list[str]] = {}
    for name, template in templates.items():
        if isinstance(template.get("uuid"), str):
            by_uuid.setdefault(template["uuid"].lower(), []).append(name)
    for value, names in by_uuid.items():
        if len(names) > 1:
            for name in names:
                report.error(name, f"uuid {value} is also used by {', '.join(n for n in names if n != name)}.")


def check_tags(templates: dict[str, dict], report: Report) -> None:
    """Warn on a tag spelt differently from the spelling most templates use."""
    counts: dict[str, dict[str, int]] = {}
    for template in templates.values():
        for tag in template.get("tags") or []:
            if isinstance(tag, str):
                spellings = counts.setdefault(tag.lower(), {})
                spellings[tag] = spellings.get(tag, 0) + 1
    for name, template in templates.items():
        for tag in template.get("tags") or []:
            if not isinstance(tag, str):
                continue
            spellings = counts[tag.lower()]
            usual = max(spellings, key=lambda s: (spellings[s], s[:1].isupper()))
            if tag != usual:
                report.warning(name, f"tag '{tag}' is spelt '{usual}' in the other templates (tags are case sensitive).")
            elif tag[:1] != tag[:1].upper():
                report.warning(name, f"tag '{tag}' should start with a capital letter (tags are case sensitive).")


# --------------------------------------------------------------------------- main


def annotate(level: str, file: str, message: str) -> None:
    if os.environ.get("GITHUB_ACTIONS") == "true":
        path = f"playbooks/templates/{file}"
        print(f"::{level} file={path},title=Playbook template::{message}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--automation-library", required=True, type=Path)
    parser.add_argument("--changed", nargs="*", default=None, help="Template files touched by the pull request")
    parser.add_argument("--base", help="Git ref the pull request targets (e.g. origin/main): sets --changed from git")
    args = parser.parse_args()
    if args.base:
        diff = subprocess.run(
            ["git", "diff", "--name-only", f"{args.base}...HEAD", "--", "playbooks/templates"],
            cwd=ROOT, capture_output=True, text=True, check=True,
        )
        args.changed = (args.changed or []) + diff.stdout.split("\n")
        args.changed = [c for c in args.changed if c]

    catalogue = load_catalogue(args.automation_library)
    if not catalogue.actions:
        print(f"No action found under {args.automation_library}: is it a checkout of automation-library?")
        return 2

    report = Report()
    files = sorted(p.name for p in TEMPLATES_DIR.glob("*.json") if p.name not in NOT_TEMPLATES)
    templates: dict[str, dict] = {}
    for name in files:
        try:
            template = json.loads((TEMPLATES_DIR / name).read_text(encoding="utf-8"))
        except ValueError as error:
            report.error(name, f"Invalid JSON: {error}")
            continue
        if check_header(name, template, report):
            check_nodes(name, template["nodes"], catalogue, report)
        if isinstance(template, dict):
            templates[name] = template
    check_uniqueness(templates, report)
    check_tags(templates, report)

    changed = None if args.changed is None else {Path(c).name for c in args.changed}
    # On a pull request, only its own files are reported in detail and annotated: the problems
    # already on main are summed up in one line, so a contributor sees what is theirs to fix
    shown = sorted(
        f for f in set(report.errors) | set(report.warnings) if changed is None or f in changed
    )
    for file in shown:
        lines = [("error", m) for m in report.errors.get(file, [])]
        lines += [("warning", m) for m in report.warnings.get(file, [])]
        print(f"\n{file}")
        for level, message in lines:
            print(f"  {'x' if level == 'error' else '!'} {message}")
            annotate(level, file, message)

    errors = sum(len(report.errors.get(f, [])) for f in shown)
    warnings = sum(len(report.warnings.get(f, [])) for f in shown)
    scope = "" if changed is None else f" ({sum(1 for f in files if f in changed)} in this pull request)"
    print(
        f"\n{len(files)} templates{scope} checked against {len(catalogue.actions)} actions and "
        f"{len(catalogue.triggers)} triggers: {errors} error(s), {warnings} warning(s)."
    )
    if changed is not None:
        elsewhere = sorted(f for f in report.errors if f not in changed)
        if elsewhere:
            print(
                f"Already on main, in files this pull request does not touch: errors in {len(elsewhere)} "
                f"template(s) ({', '.join(elsewhere)}). They do not block this pull request."
            )
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
