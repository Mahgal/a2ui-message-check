#!/usr/bin/env python3
"""a2ui-message-check 0.1.0 -- validate Google A2UI 1.0 agent messages.

Checks an A2UI 1.0 message (JSON) *before* it reaches a renderer, catching
the problems that blow up a generated UI or trigger an unwanted action:

  * unknown component types
  * destructive actions with no confirmation step
  * buttons / actions with no label or accessible label
  * empty text content
  * a surface with no id or no components
  * component nesting deeper than MAX_DEPTH
  * suspected secrets / tokens sitting in the message payload
  * form fields with no label
  * duplicate component ids

Stdlib only. No network, no dependencies, no build step.

Scope note: A2UI 1.0 is a wire protocol whose exact schema is still
settling. This tool deliberately checks *generic structural rules* --
the shape every A2UI message has (surface, components, actions) -- and
treats anything it does not recognise as a warning, never as a hard-coded
protocol detail. Unknown fields are ignored; unknown component types are
flagged medium, not errors. If Google renames a field, this tool keeps
working; it just stops knowing that one field.

Usage:
    python3 a2ui_message_check.py message.json
    python3 a2ui_message_check.py --demo          # built-in bad fixture
    python3 a2ui_message_check.py --demo --json   # machine-readable output
    python3 a2ui_message_check.py msg.json --fail-on-severity high

Exit codes: 0 = clean (or findings below the --fail-on-severity bar),
1 = findings at or above the bar (by design -- wire it into CI),
2 = usage or I/O error (missing file, malformed JSON, wrong top level).
"""

import argparse
import json
import re
import sys

VERSION = "0.1.0"
MAX_DEPTH = 6

# Component types this checker knows. Anything else is reported as
# "unknown component type" (medium) -- the renderer may drop it, render a
# fallback, or crash, depending on the implementation. This list is the
# generic A2UI 1.0 surface vocabulary, not a verbatim schema copy.
KNOWN_COMPONENT_TYPES = {
    "text", "heading", "paragraph", "button", "image", "link",
    "input", "text-field", "textarea", "select", "checkbox", "radio",
    "switch", "toggle", "date-picker", "slider", "search-field",
    "container", "row", "column", "stack", "list", "card",
    "divider", "spacer", "video", "form", "badge", "avatar",
    "table", "tabs", "accordion", "progress", "spinner", "icon", "chip",
}

# Action types that must not fire without a confirmation step. The list is
# deliberately short: only actions whose effect cannot be undone by
# re-rendering (delete, pay, confirm, ...). Anything else is left alone.
DESTRUCTIVE_ACTIONS = {
    "delete", "remove", "submit-payment", "confirm", "confirm-payment",
    "purchase", "charge", "pay",
}

# Component types that need a human-visible label (form fields).
LABELLED_FIELD_TYPES = {
    "input", "text-field", "textarea", "select", "checkbox", "radio",
    "switch", "toggle", "date-picker", "slider", "search-field",
}

# Component types that need a label because the user activates them.
ACTIONABLE_TYPES = {"button", "link"}

# Keys whose string value is treated as a suspected credential. Values that
# look like placeholders ("xxx", "YOUR_API_KEY", "${...}") are ignored.
SECRET_KEYS = {
    "api_key", "apikey", "api-key", "secret", "client_secret",
    "access_token", "auth_token", "password", "private_key", "token",
}

PLACEHOLDER_MARKERS = ("example", "placeholder", "xxx", "your_", "test",
                       "dummy", "changeme", "${", "<", "*****")

SECRET_PATTERNS = [
    (re.compile(r"sk-[A-Za-z0-9]{8,}"), "looks like an OpenAI-style secret key (sk-...)"),
    (re.compile(r"sk-(live|proj|test)-[A-Za-z0-9]{8,}"), "looks like a live secret key (sk-live-...)"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "looks like an AWS access key id (AKIA...)"),
    (re.compile(r"ghp_[A-Za-z0-9]{20,}"), "looks like a GitHub personal access token (ghp_...)"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "looks like a Slack token (xox...)"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
     "looks like a JWT bearer token (eyJ...)"),
    (re.compile(r"(?i)(api[_-]?key|secret|password|access[_-]?token)\s*[:=]\s*['\"]?\S{8,}"),
     "embeds a credential assignment (api_key=... / password=...)"),
    (re.compile(r"(?i)Bearer\s+[A-Za-z0-9._\-~+/=]{16,}"),
     "embeds a Bearer token"),
]

SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1}


class Finding:
    """One problem found in a message: severity, check id, JSON path,
    human explanation, and a concrete fix."""

    def __init__(self, severity, check, location, message, fix):
        self.severity = severity
        self.check = check
        self.location = location
        self.message = message
        self.fix = fix

    def as_dict(self):
        return {"severity": self.severity, "check": self.check,
                "location": self.location, "message": self.message,
                "fix": self.fix}

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Finding(%r, %r, %r)" % (self.severity, self.check, self.location)


def _is_blank(value):
    return value is None or (isinstance(value, str) and not value.strip())


def _has_label(component):
    """A label, an accessible label, or an aria-label all count."""
    for key in ("label", "accessibilityLabel", "accessibleLabel", "aria-label"):
        if isinstance(component.get(key), str) and component[key].strip():
            return True
    return False


def _action_has_confirmation(action):
    """Accept any of the common confirmation spellings."""
    if not isinstance(action, dict):
        return False
    for key in ("confirmation", "requiresConfirmation", "confirm",
                "requireConfirmation"):
        value = action.get(key)
        if value is True:
            return True
        if isinstance(value, dict) and value:
            return True
    return False


def _actions_of(component):
    """Yield every action dict attached to a component."""
    action = component.get("action")
    if isinstance(action, dict):
        yield action
    actions = component.get("actions")
    if isinstance(actions, list):
        for item in actions:
            if isinstance(item, dict):
                yield item


def _mask_secret(value):
    """Show just enough of a suspected secret to identify it, never all."""
    text = str(value)
    if len(text) <= 8:
        return text[:2] + "***"
    return text[:8] + "***"


def _is_placeholder(value):
    lowered = str(value).strip().lower()
    if not lowered or lowered in ("xxx", "none", "null", "test"):
        return True
    return any(marker in lowered for marker in PLACEHOLDER_MARKERS)


def _check_component(component, path, depth, seen_ids, findings):
    """Walk one component (recursively into children), appending findings."""
    if not isinstance(component, dict):
        findings.append(Finding(
            "medium", "invalid-component", path,
            "component is %s, not an object; the renderer cannot use it"
            % type(component).__name__,
            "replace it with an object like {\"type\": \"text\", \"text\": \"...\"}"))
        return

    comp_id = component.get("id")
    if isinstance(comp_id, str) and comp_id:
        if comp_id in seen_ids:
            findings.append(Finding(
                "high", "duplicate-id", path + ".id",
                "component id %r is used more than once; the renderer cannot "
                "tell the two apart" % comp_id,
                "give every component a unique id"))
        else:
            seen_ids.add(comp_id)

    ctype = component.get("type")
    if _is_blank(ctype):
        findings.append(Finding(
            "medium", "unknown-component-type", path + ".type",
            "component has no type; the renderer does not know what to draw",
            "set \"type\" to a known A2UI component type, e.g. \"text\""))
        ctype = None
    elif ctype not in KNOWN_COMPONENT_TYPES:
        findings.append(Finding(
            "medium", "unknown-component-type", path + ".type",
            "unknown component type %r; the renderer may drop it or render "
            "a fallback" % ctype,
            "check the A2UI 1.0 component list and replace it with a known "
            "type, or remove the component"))

    if depth > MAX_DEPTH:
        findings.append(Finding(
            "medium", "nesting-depth", path,
            "component is nested %d levels deep (limit %d); deep trees "
            "break small renderers and screen readers" % (depth, MAX_DEPTH),
            "flatten the layout: pull this component up or split the "
            "surface into smaller surfaces"))

    if ctype in ("text", "heading", "paragraph") and _is_blank(component.get("text")):
        findings.append(Finding(
            "low", "empty-text", path + ".text",
            "%s component has empty text; it renders as a blank hole" % ctype,
            "fill in the text, or remove the component"))

    if ctype in ACTIONABLE_TYPES or "action" in component or "actions" in component:
        if not _has_label(component):
            findings.append(Finding(
                "medium", "missing-label", path,
                "%s has an action but no label or accessible label; screen "
                "reader users hear only \"button\"" % (ctype or "component"),
                "add \"label\": \"...\" and \"accessibilityLabel\": \"...\""))

    if ctype in LABELLED_FIELD_TYPES and not _has_label(component):
        findings.append(Finding(
            "medium", "form-field-missing-label", path,
            "%s field %r has no label; users cannot tell what to type"
            % (ctype, component.get("name") or comp_id or "?"),
            "add \"label\": \"...\" describing the field"))

    for action in _actions_of(component):
        atype = action.get("type")
        if isinstance(atype, str) and atype in DESTRUCTIVE_ACTIONS:
            if not _action_has_confirmation(action):
                findings.append(Finding(
                    "high", "destructive-no-confirmation", path + ".action",
                    "destructive action %r runs with no confirmation step; "
                    "one bad agent turn deletes data or charges money"
                    % atype,
                    "add \"confirmation\": true (or a confirmation object "
                    "with a message) to the action"))

    children = component.get("children")
    if children is None:
        children = component.get("components")
    if isinstance(children, list):
        for index, child in enumerate(children):
            _check_component(child, "%s.children[%d]" % (path, index),
                             depth + 1, seen_ids, findings)


def _scan_secrets(node, path, reported, findings):
    """Walk the whole message looking for suspected secrets in string values."""
    if isinstance(node, dict):
        for key, value in node.items():
            child_path = "%s.%s" % (path, key)
            if isinstance(value, str) and key.lower() in SECRET_KEYS:
                if not _is_placeholder(value) and len(value.strip()) >= 8:
                    if child_path not in reported:
                        reported.add(child_path)
                        findings.append(Finding(
                            "high", "secret-in-payload", child_path,
                            "field %r holds a value that looks like a live "
                            "credential (%s); secrets must never travel in "
                            "a UI message" % (key, _mask_secret(value)),
                            "remove the secret from the message; fetch it "
                            "server-side or pass a reference instead"))
            _scan_secrets(value, child_path, reported, findings)
    elif isinstance(node, list):
        for index, item in enumerate(node):
            _scan_secrets(item, "%s[%d]" % (path, index), reported, findings)
    elif isinstance(node, str):
        if node in ("",):
            return
        for pattern, description in SECRET_PATTERNS:
            match = pattern.search(node)
            if match:
                if path not in reported:
                    reported.add(path)
                    findings.append(Finding(
                        "high", "secret-in-payload", path,
                        "value %s: %s"
                        % (_mask_secret(match.group(0)), description),
                        "remove the secret from the message; fetch it "
                        "server-side or pass a reference instead"))
                break


def check_message(message):
    """Validate one parsed A2UI message dict. Returns a list of Findings."""
    if not isinstance(message, dict):
        raise ValueError("top-level JSON must be an object, got %s"
                         % type(message).__name__)
    findings = []
    surface = message.get("surface")
    if surface is None:
        findings.append(Finding(
            "high", "surface-missing", "$.surface",
            "message has no surface; there is nothing for the renderer "
            "to draw",
            "add a \"surface\" object with an \"id\" and \"components\""))
    elif not isinstance(surface, dict):
        findings.append(Finding(
            "high", "surface-invalid", "$.surface",
            "surface is %s, not an object" % type(surface).__name__,
            "make \"surface\" an object with an \"id\" and \"components\""))
    else:
        if _is_blank(surface.get("id")):
            findings.append(Finding(
                "medium", "surface-missing-id", "$.surface.id",
                "surface has no id; the renderer cannot address or update it",
                "add \"id\": \"...\" to the surface"))
        components = surface.get("components")
        if not isinstance(components, list) or not components:
            findings.append(Finding(
                "high", "surface-no-components", "$.surface.components",
                "surface has no components; it renders as a blank screen",
                "add at least one component to \"components\""))
        else:
            seen_ids = set()
            for index, component in enumerate(components):
                _check_component(component,
                                 "$.surface.components[%d]" % index,
                                 1, seen_ids, findings)
    _scan_secrets(message, "$", set(), findings)
    return findings


def load_message_file(path):
    """Read and parse a message file. Raises ValueError / OSError."""
    with open(path, encoding="utf-8") as handle:
        try:
            data = json.load(handle)
        except json.JSONDecodeError as exc:
            raise ValueError("%s: malformed JSON: %s" % (path, exc)) from exc
    if not isinstance(data, dict):
        raise ValueError("%s: top-level JSON must be an object, got %s"
                         % (path, type(data).__name__))
    return data


# --- built-in fixtures -------------------------------------------------
# The --demo fixture is the same JSON as examples/bad.json, and the good
# fixture is examples/good.json. Both are generated from these constants
# (see examples/README note) so demo output and the files can never drift.

BAD_FIXTURE = {
    "surface": {
        "id": "checkout-surface",
        "components": [
            {"id": "welcome", "type": "text", "text": ""},
            {"id": "delete-btn", "type": "button",
             "action": {"type": "delete", "target": "account"}},
            {"id": "mystery", "type": "carousel-3d",
             "items": ["a", "b"]},
            {"id": "email-field", "type": "input", "name": "email"},
        ],
    },
    "metadata": {"apiKey": "sk-live-9f8K2mQ7xR4tYvW1zA"},
}

GOOD_FIXTURE = {
    "surface": {
        "id": "checkout-surface",
        "components": [
            {"id": "welcome", "type": "text",
             "text": "Welcome back, Mahgal."},
            {"id": "pay-btn", "type": "button", "label": "Pay $12.00",
             "accessibilityLabel": "Pay 12 dollars now",
             "action": {"type": "submit-payment", "target": "checkout",
                        "confirmation": True}},
            {"id": "email-field", "type": "input", "name": "email",
             "label": "Email address"},
            {"id": "note", "type": "text",
             "text": "A receipt will be sent to your email."},
        ],
    },
}


def format_report(findings, source_label, as_json=False):
    """Render findings as human-readable text, or as JSON with --json."""
    if as_json:
        counts = summarize(findings)
        return json.dumps({"tool": "a2ui-message-check", "version": VERSION,
                           "source": source_label, "counts": counts,
                           "findings": [f.as_dict() for f in findings]},
                          indent=2, ensure_ascii=False)
    lines = ["a2ui-message-check %s -- %s" % (VERSION, source_label), ""]
    lines.append("Findings (%d)" % len(findings))
    lines.append("-" * 72)
    for index, finding in enumerate(findings, 1):
        lines.append("%d. [%s] [%s] %s: %s  Fix: %s"
                     % (index, finding.severity, finding.check,
                        finding.location, finding.message, finding.fix))
    if not findings:
        lines.append("(none -- message looks clean)")
    lines.append("")
    counts = summarize(findings)
    lines.append("Summary: %d finding(s) -- high: %d, medium: %d, low: %d"
                 % (len(findings), counts["high"], counts["medium"],
                    counts["low"]))
    if findings:
        lines.append("Result: %d issue(s) found" % len(findings))
    else:
        lines.append("Result: clean -- 0 issues")
    return "\n".join(lines) + "\n"


def summarize(findings):
    counts = {"high": 0, "medium": 0, "low": 0}
    for finding in findings:
        counts[finding.severity] += 1
    return counts


def exit_code_for(findings, fail_on):
    """0 unless a finding meets the --fail-on-severity bar."""
    if fail_on == "none":
        return 0
    if fail_on is None:
        return 1 if findings else 0
    bar = SEVERITY_RANK[fail_on]
    for finding in findings:
        if SEVERITY_RANK[finding.severity] >= bar:
            return 1
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="a2ui_message_check.py",
        description="Validate a Google A2UI 1.0 agent message before it "
                    "reaches a renderer.")
    parser.add_argument("file", nargs="?", default=None,
                        help="A2UI message JSON file to check")
    parser.add_argument("--demo", action="store_true",
                        help="check the built-in bad fixture (exits 1, "
                             "by design -- it has findings)")
    parser.add_argument("--good", action="store_true",
                        help="check the built-in good fixture (exits 0)")
    parser.add_argument("--json", action="store_true",
                        help="emit findings as JSON instead of text")
    parser.add_argument("--fail-on-severity",
                        choices=["high", "medium", "low", "none"],
                        default=None,
                        help="exit 1 only when a finding meets this "
                             "severity bar (default: any finding exits 1)")
    parser.add_argument("--max-depth", type=int, default=MAX_DEPTH,
                        help="nesting limit (default %(default)s)")
    parser.add_argument("--version", action="version",
                        version="a2ui-message-check " + VERSION)
    return parser


def main(argv=None):
    global MAX_DEPTH
    args = build_parser().parse_args(argv)
    MAX_DEPTH = args.max_depth

    if args.demo and args.good:
        print("error: --demo and --good are mutually exclusive",
              file=sys.stderr)
        return 2
    if args.demo:
        message, label = BAD_FIXTURE, "--demo fixture"
    elif args.good:
        message, label = GOOD_FIXTURE, "--good fixture"
    elif args.file:
        try:
            message = load_message_file(args.file)
        except (OSError, ValueError) as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 2
        label = args.file
    else:
        print("error: give a message file, --demo, or --good",
              file=sys.stderr)
        return 2

    findings = check_message(message)
    print(format_report(findings, label, as_json=args.json), end="")
    return exit_code_for(findings, args.fail_on_severity)


if __name__ == "__main__":
    sys.exit(main())
