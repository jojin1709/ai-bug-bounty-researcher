# Feature and endpoint inventory

The inventory is the research memory. It is stored as JSON under `.bbr/inventory.json` and can be exported/imported as CSV for human review. Endpoints are discovered dynamically from the authorized application — never hardcode a target's endpoints into the engine.

## Feature fields

| Field | Meaning |
| --- | --- |
| `id` | Stable feature ID (`F-0001`, …) |
| `name` | Human-readable feature name (for example “Session notes”) |
| `description` | Intended behavior and workflow notes |
| `endpointId` / `method` | Linked endpoint and HTTP method |
| `authRequired` | `none`, `session`, `token`, `basic`, `oauth`, `unknown` |
| `requiredRole` | Role intended to use the feature, when known |
| `relatedFeatures` | Feature IDs that interact (chains, shared objects) |
| `discoveryStatus` | `discovered`, `mapped`, `archived` |
| `testingStatus` | `not_tested`, `planned`, `in_progress`, `tested`, `blocked` |
| `potentialFindings` | Finding IDs linked to this feature |
| `validationStatus` | `none`, `hypothesis`, `validating`, `confirmed`, `false_positive` |
| `evidenceRefs` | Evidence record IDs |
| `tags` | Free-form labels (for example `api`, `authentication`, `form`) |

## Endpoint fields

| Field | Meaning |
| --- | --- |
| `id` | Stable endpoint ID (`E-0001`, …) |
| `method` | HTTP method |
| `host` / `normalizedPath` | Host and path template with `{param}` placeholders |
| `url` | A concrete observed URL, when available |
| `params` | Path/query/header/cookie/body parameters with locations |
| `auth` | Inferred authentication requirement |
| `rolesSeen` | Roles observed using the endpoint |
| `source` | `browser`, `crawl`, `openapi`, `har`, `robots`, `sitemap`, `js`, `manual` |
| `featureIds` | Linked features |
| `inScope` | Whether the endpoint is inside authorized scope |

## Lifecycle

1. `discovered` → `mapped` once the workflow/intended behavior is understood.
2. `not_tested` → `planned` when scenarios are generated → `in_progress`/`tested` as tests run → `blocked` when authorization, accounts or scope clarification is needed.
3. `validationStatus` mirrors finding validation: `none` → `hypothesis` → `validating` → `confirmed` or `false_positive`.

## Example rows (illustrative only — always discover dynamically)

| Feature | Endpoint | Finding state |
| --- | --- | --- |
| Session ACL | `PATCH /sessions/{id}/acl` | Under review |
| Session notes | `PATCH /sessions/{id}/notes` | Not tested |
| Session recordings | `GET /sessions/{id}/recordings` | Discovered |
| Workspace CRUD | `/enterprise/workspaces` | Not tested |
| OAuth connect | `/integrations/oauth2` | Discovered |

## Commands

- `node src/cli.ts inventory list` / `list --type endpoints`
- `node src/cli.ts inventory stats`
- `node src/cli.ts inventory export --format json|csv --output <file>`
- `node src/cli.ts inventory import --file <file> [--format json|csv] [--base <url>]`
