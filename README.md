![a2ui-message-check demo](demo.png)

# a2ui-message-check

**Validate Google A2UI 1.0 agent messages before they reach a renderer: unknown components, destructive actions without confirmation, missing labels, leaked secrets in payloads, duplicate ids. Stdlib only.**

Google shipped A2UI 1.0 on 2026-12-07 — the first stable open protocol that lets an AI agent generate an interactive interface instead of just text, with renderers and SDKs for web, Android, and iOS. Every agent that adopts it now emits UI as protocol messages, and a bad message is worse than bad text: a `delete` action with no confirmation step, a button with no label, or a live API key sitting in the payload will happily render — and then delete data, confuse screen-reader users, or leak a credential. Yesterday's `genui-a11y-check` scans the *rendered* HTML; this tool scans the A2UI message *before* the renderer ever sees it. The built-in demo catches **6 findings in a single bad message (2 high, 3 medium, 1 low) in 0.051 s** (median of 7 runs), and the fixed version of the same message comes back **0 findings**.

## Why now

A2UI 1.0 landed 2026-12-07, so the first wave of agents is wiring up message emitters right now — today, while the protocol is new and nobody's emitter has been battle-tested. The failure modes are already predictable: agents invent component types that don't exist, forget confirmation on destructive actions, skip labels, and paste secrets into payloads because the payload is "just JSON". There is no validator for the wire format yet; this is the first one, built within 24 hours of the release. It runs before the renderer, so the mistake never becomes a UI your users can click.

## Quick start

No dependencies. Python 3.8+ is all you need.

```bash
git clone https://github.com/Mahgal/a2ui-message-check.git
cd a2ui-message-check
python3 a2ui_message_check.py --demo
```

Scan your own message:

```bash
python3 a2ui_message_check.py path/to/message.json
```

Exit codes: `0` = clean, `1` = findings (by design — wire it into CI and fail the build), `2` = usage or I/O error (missing file, malformed JSON).

Note: `--demo` checks the built-in bad fixture, so it exits `1` — that is the designed behaviour, not an error. The fixed message exits `0`: `python3 a2ui_message_check.py --good`, or scan [`examples/good.json`](examples/good.json).

Fail only on serious findings:

```bash
python3 a2ui_message_check.py message.json --fail-on-severity high
```

Machine-readable output for CI:

```bash
python3 a2ui_message_check.py message.json --json
```

## Example output

`python3 a2ui_message_check.py --demo` (output saved verbatim in [`demo.txt`](demo.txt)):

```
a2ui-message-check 0.1.0 -- --demo fixture

Findings (6)
------------------------------------------------------------------------
1. [low] [empty-text] $.surface.components[0].text: text component has empty text; it renders as a blank hole  Fix: fill in the text, or remove the component
2. [medium] [missing-label] $.surface.components[1]: button has an action but no label or accessible label; screen reader users hear only "button"  Fix: add "label": "..." and "accessibilityLabel": "..."
3. [high] [destructive-no-confirmation] $.surface.components[1].action: destructive action 'delete' runs with no confirmation step; one bad agent turn deletes data or charges money  Fix: add "confirmation": true (or a confirmation object with a message) to the action
4. [medium] [unknown-component-type] $.surface.components[2].type: unknown component type 'carousel-3d'; the renderer may drop it or render a fallback  Fix: check the A2UI 1.0 component list and replace it with a known type, or remove the component
5. [medium] [form-field-missing-label] $.surface.components[3]: input field 'email' has no label; users cannot tell what to type  Fix: add "label": "..." describing the field
6. [high] [secret-in-payload] $.metadata.apiKey: field 'apiKey' holds a value that looks like a live credential (sk-live-***); secrets must never travel in a UI message  Fix: remove the secret from the message; fetch it server-side or pass a reference instead

Summary: 6 finding(s) -- high: 2, medium: 3, low: 1
Result: 6 issue(s) found
```

## Before / after

The same message, before and after fixing — [`examples/bad.json`](examples/bad.json) (6 findings) vs [`examples/good.json`](examples/good.json) (clean, exit 0):

| # | Before (bad.json) | After (good.json) |
|---|-------------------|-------------------|
| 1 | Empty `text` component | Filled in: "Welcome back, Mahgal." |
| 2 | `delete` button with no label | Label + `accessibilityLabel` added |
| 3 | `delete` action, no confirmation | `submit-payment` with `"confirmation": true` |
| 4 | Unknown type `carousel-3d` | Removed; only known types remain |
| 5 | `input` field with no label | `"label": "Email address"` |
| 6 | Live key `sk-live-...` in `metadata.apiKey` | Secret removed from the payload entirely |

## What it checks

- **Unknown component type** (medium) — a type outside the generic A2UI 1.0 vocabulary; the renderer may drop it or render a fallback.
- **Destructive action without confirmation** (high) — `delete`, `submit-payment`, `confirm`, `purchase`, `charge` and friends with no `confirmation` / `requiresConfirmation` step.
- **Button / action without a label** (medium) — no `label`, `accessibilityLabel`, or `aria-label`; screen readers announce only "button".
- **Empty text** (low) — a `text` / `heading` / `paragraph` component with blank content renders as a hole.
- **Surface problems** — missing surface (high), missing surface `id` (medium), no components (high).
- **Nesting depth** (medium) — components nested more than 6 levels deep; `--max-depth` overrides.
- **Secrets in the payload** (high) — `sk-...`, `AKIA...`, `ghp_...`, JWTs, `api_key=...`, `Bearer ...`, or credential-named fields (`apiKey`, `token`, `password`...). Suspected secrets are masked in the report — the full value is never printed. Placeholder values (`YOUR_API_KEY`, `xxx`, `${...}`) are ignored.
- **Form field without a label** (medium) — `input`, `select`, `checkbox`, `date-picker` and friends with no label (a `placeholder` is *not* a label).
- **Duplicate component id** (high) — the same `id` twice; the renderer cannot tell the two apart.

## Scope note

A2UI 1.0 is a wire protocol whose exact schema is still settling, so this tool checks **generic structural rules** — the shape every A2UI message has (surface, components, actions) — not a verbatim schema copy. Anything it does not recognise is a warning, never a hard-coded protocol detail: unknown fields are ignored, unknown component types are flagged medium. If Google renames a field, the tool keeps working.

## Tests

35 tests (stdlib `unittest`), covering the good/bad fixtures, every check, the nesting boundary (6 clean / 7 flagged), secret patterns and placeholder exclusions, malformed JSON, missing files, and the CLI exit codes:

```bash
python3 -m unittest discover -s tests
```

## License

MIT — see [LICENSE](LICENSE).

## Topics

a2ui, google, ai-agents, generative-ui, validation, json, cli, python, developer-tools, accessibility
