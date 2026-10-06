# UX Contract

## Product context

- Audience: Linux security operators and GateGuardian administrators.
- Primary jobs: review alerts, inspect endpoint health, triage findings, and manage enrollment.
- Active locale: English.
- Accessibility target: WCAG 2.2 AA.

## Business-context sources

| Domain / scope | Authoritative source | Source type | Reviewed date |
|---|---|---|---|
| Permissions and roles | `server/server/auth.js`, `server/server/api.js` | Server contract | 2026-10-06 |
| Agent identity and ingest | `server/server/ingest.js` | API contract | 2026-10-06 |
| Alert lifecycle | `server/server/db.js`, `server/server/api.js` | Domain contract | 2026-10-06 |

## Visual contract

- Project design context: `DESIGN.md`.
- Runtime token source: `src/index.css` and shared `src/components/ui.jsx` primitives.
- Supported theme: dark operations console.

## Canonical UI Map

| Capability | Canonical owner | Source of truth | Allowed variants | Verification |
|---|---|---|---|---|
| Select/Listbox | Native HTML select | `DESIGN.md` | native | keyboard + popup |
| Form | Screen form using shared field styles | this contract | create / edit / search | server test + build |
| Scrollbar | Global application stylesheet | `src/index.css` | geometry exceptions | strict UI audit |
| CRUD | Server-authorized route and matching screen | `server/server/api.js` | return / stay | server test |

## Component behavior

- Mutations are pessimistic: disable duplicate submission, keep the entered value,
  and show an inline error that permits retry.
- Secret fields stay masked and use password-manager-compatible autocomplete.
- Textareas do not resize manually; long notes scroll inside the field.
- Native selects are used for small fixed option sets.

## Navigation and data behavior

- Alert search and filters remain in the URL.
- Empty, loading, error, and permission states stay inside the application shell.
- Server authorization is authoritative; the UI may hide unavailable actions but
  must handle `401` and `403` responses.

## Validation

- Product forms use `noValidate` and application-owned inline errors.
- The server validates identity, permissions, enums, and bounded input sizes.
- Credentials and enrollment tokens never appear in URLs or persistent browser storage.

## Verification

- `npm test`
- `npm run build`
- strict frontend-design-premium project audit
