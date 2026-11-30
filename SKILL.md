---
name: ai-catalog-go
description: Use this skill whenever the user is writing Go code that reads, queries, discovers, validates, or verifies AI Catalog documents (application/ai-catalog+json) — catalogs that index MCP servers, A2A agents, agent skills, datasets, and nested catalogs. Triggers include importing github.com/Agent-Card/ai-catalog-go, loading a catalog from a file, URL, or domain, finding entries by identifier, type, tag, or version, checking catalog conformance, verifying Trust Manifest signatures, or computing digests and JCS canonical forms for AI Catalog signing.
license: Apache-2.0
compatibility: Go module github.com/Agent-Card/ai-catalog-go; the minimum Go version is declared in its go.mod.
metadata:
  author: ai-catalog-go
  version: "0.9.0"
---

# AI Catalog Go SDK

`github.com/Agent-Card/ai-catalog-go` parses, queries, validates, and verifies [AI Catalog](https://ai-catalog.io/spec/) documents.

```bash
go get github.com/Agent-Card/ai-catalog-go
```

## Spec version and identifiers

The SDK implements AI Catalog spec v0.9, a release candidate for v1.0.

- Write `"specVersion": "0.9"` in catalogs you produce. v0.9 is not an alias for v1.0.
- `Validate` accepts major versions up to 1, so both `"0.9"` and `"1.0"` pass, and rejects higher majors.
- The recommended identifier form is `urn:air:{publisher}:{name}[:{kind}]`, for example `urn:air:acme.com:engineering/code-review:skill`. `{name}` is publisher-defined and may contain `/` or `.`; `{kind}` is an optional single segment.
- Catalog, entry, host, and publisher objects are open: unrecognized members are allowed. The typed Go structs drop them when you re-marshal, but `Verify`, `trust.CanonicalizeForSignature`, and `TrustManifest.Raw()` work from the original bytes, so signatures still cover them.

## Pick a package

| Need | Package | Entry points |
|---|---|---|
| Parse, serialize, query a document | `catalog` | `ParseFile`, `AICatalog.GetByID`, `GetByType`, `GetByTag`, `Search` |
| Load from a file or URL | `provider` | `provider.JSON(path)`, `provider.Web(ctx, url)` |
| Find a catalog from a domain | `discovery` | `discovery.Discover(ctx, "example.com")` |
| Check structure and conformance | `validate` | `validate.Validate(doc)`, `validate.Source(ctx, src)` |
| Check signatures and artifacts | `validate` | `validate.Verify(ctx, raw, fetcher)` |
| Digests, JCS, ES256 primitives | `trust` | `VerifyDigest`, `CanonicalizeForSignature`, `VerifyES256` |

OCI packaging is a reference example in `examples/oci`, not part of the supported API.

## Load and query

```go
import (
	"context"

	"github.com/Agent-Card/ai-catalog-go/catalog"
	"github.com/Agent-Card/ai-catalog-go/provider"
)

src, err := provider.Web(ctx, "https://acme-corp.com"+catalog.WellKnownPath)
doc, err := src.Load(ctx)

entry, ok := doc.GetByID("urn:air:acme-corp.com:weather:mcp")
servers := doc.GetByType(catalog.MediaTypeMCPServerCard)
agents := doc.GetByType(catalog.MediaTypeA2AAgentCard)
hits := doc.Search("weather")
```

- A parsed `*catalog.AICatalog` needs no `Source`; call its methods directly (`catalog.ParseFile("ai-catalog.json")`).
- Query methods cover that one document's entries. Nested catalog entries (`catalog.MediaTypeCatalog`) are not followed; load them yourself.
- `provider.WithHTTPClient(c)` and `provider.WithFetcher(f)` customize the transport.
- Multiple versions share an `identifier`: `doc.Versions(id)`, `doc.GetByIDAndVersion(id, "2.0.0")`, `doc.GetLatest(id)`.
- `entry.ResolveDisplayName()` returns `displayName`, or else the whole `{name}` of a `urn:air` identifier (for any other identifier, the segment after the last `:` or `/`).

## Discover a catalog from a domain

```go
import "github.com/Agent-Card/ai-catalog-go/discovery"

result, err := discovery.Discover(ctx, "example.com")
// result.Catalog is the parsed document; result.Raw is the bytes as served.
```

`Discover` accepts a URL or bare domain and follows the spec's procedure: the URL itself, a `Link: rel="ai-catalog"` header, an HTML `<link rel="ai-catalog">`, then `/.well-known/ai-catalog.json`. When nothing is found, `errors.Is(err, discovery.ErrNotFound)` is true and `*discovery.NotFoundError` lists every URL tried.

Only `https` is requested, redirects to `http` are refused, and responses are capped at 10 MiB. Discovery does not block private addresses. A service that runs it for untrusted callers must pass `discovery.WithFetcher(...)` or `WithHTTPClient` with a restricting dialer.

## Validate

```go
import "github.com/Agent-Card/ai-catalog-go/validate"

result := validate.Validate(doc)
if !result.IsValid {
	for _, d := range result.Errors {
		log.Printf("%s %s: %s", d.Code, d.Path, d.Message)
	}
}
log.Printf("conformance level: %s", result.ConformanceLevel)
```

- Match on `Diagnostic.Code`, never on the message.
- `Validate` is offline and structural, so it reports at most `Discoverable`. It never reports `Trusted`.
- Profile violations and expired or not-yet-valid signatures are warnings; `alg` `none` is an error.
- Options: `validate.WithClock(fn)` and `validate.WithMaxNestingDepth(n)` (default 4).

## Verify signatures (Trusted level)

`Trusted` comes only from `validate.Verify`, which checks signatures and artifact bytes. Give it the catalog bytes exactly as served: signatures cover members the typed model does not keep, so a re-serialized document fails or silently verifies the wrong payload.

```go
fetcher := validate.FetcherFunc(func(ctx context.Context, url string) ([]byte, error) {
	// Fetch url safely: https only, no private addresses, size and time limits.
})

v, err := validate.Verify(ctx, raw, fetcher,
	validate.WithBaseURL(catalogURL),
	validate.WithAuthorizedOperators("did:web:example.com"))
```

- The SDK has no HTTP client for this. The `Fetcher` you supply must enforce the spec's safe-fetching rules.
- Get `raw` from `discovery.Result.Raw`, or from a built-in provider through `catalog.RawSource.Raw(ctx)`.
- Each check is an `Outcome` with status `verified`, `failed`, or `unverifiable` (the check could not run, for example a failed fetch). Treat `unverifiable` as not verified.
- `v.ConformanceLevel` is `trusted` only when at least one root entry has a verified publisher endorsement and no publisher-signed manifest fails.
- `v.CatalogAuthorized` is true only for signers passed to `WithAuthorizedOperators`.

## Trust primitives

```go
import "github.com/Agent-Card/ai-catalog-go/trust"

ok, err := trust.VerifyDigest("sha256:9f86d0...", data)
payload, err := trust.CanonicalizeForSignature(raw) // JCS of the document without its own signature.jws
canonical, err := trust.CanonicalizeTrustManifest(&entry.TrustManifests[0])
```

- A manifest read from a document is canonicalized from its original bytes (`TrustManifest.Raw()`), so unmodeled members stay covered. A manifest built or changed in code is canonicalized from its serialization; sign what `CanonicalizeTrustManifest` returns.
- `trust.ParseES256Key` and `trust.VerifyES256` verify one detached ES256 JWS against a P-256 JWK. Use the original bytes as the payload source.

## Common mistakes

- Treating `validate.Validate` output as proof of trust. Only `Verify` can report `Trusted`.
- Passing a parsed and re-marshalled document to `Verify`. Pass the served bytes.
- Using an unrestricted HTTP client as the verification `Fetcher`.
- Assuming query methods descend into nested catalogs.
- Parsing identifiers by hand. Treat `identifier` as opaque unless you need the `urn:air` publisher.
