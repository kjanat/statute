# Changelog

All notable changes to statute are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). statute is pre-1.0; minor releases may include breaking surface-API changes.

## [Unreleased]

## [0.14.1] - 2026-12-22

### Fixed

- Forward empty HTTP/2 requests without `Transfer-Encoding: chunked`. Upstreams that reject body framing on GET or HEAD, such as the GitHub API, returned 400. HTTP/3 requests keep streaming framing because their trailers can arrive undeclared.

## [0.14.0] - 2026-12-22

### Added

- Add `RedactErrorBody(pattern, replacement)`. It replaces every regular-expression match in 4xx and 5xx response bodies and streams other responses unchanged. Use it to hide addresses or internal names that an upstream puts in its error messages. See [error-body redaction](docs/production.md#error-body-redaction).

## [0.13.3] - 2026-12-12

### Changed

- Refresh dependencies for HTTP/3, Docker discovery, body buffering, response compression, and the migration CLI. The Traefik migration CLI now uses `go.yaml.in/yaml/v4` to read YAML inputs.

- Limit the nightly Go image mirror to the pinned image and the latest stable tag of that variant. Resume the full archive backfill in bounded batches from a saved checkpoint. See the [Go image mirror guide](docs/go-image-sync.md).

- Update the HTML rewriting research engine to `lol_html` v3.0.3 and use the Binaryen version pinned by mise for comparisons.

### Security

- Update the Go toolchain to 1.27.5 and `golang.org/x/net` to v0.65.0. Update the OpenTelemetry logs SDK to v1 in the Traefik compatibility oracle.

## [0.13.2] - 2026-11-11

### Changed

- Update Brotli to v1.3.0, `github.com/klauspost/compress` to v1.20.4, and `go.yaml.in/yaml/v3` to v3.0.6.

### Security

- Update the Go toolchain to 1.27.4 and `golang.org/x/crypto` to v0.59.0.

## [0.13.1] - 2026-11-07

### Security

- Update `github.com/klauspost/compress` to v1.20.2. It fixes a panic in zstd `DecodeAll` on crafted input ([GO-2026-6865](https://pkg.go.dev/vuln/GO-2026-6865)). statute uses only the zstd encoder, for `EncodeResponse`.

## [0.13.0] - 2026-10-31

### Changed

- `statute migrate traefik` writes listeners, upstreams, routes, fallback routes and Docker policy as separate functions, with a comment naming each element's source object. Long chains, argument lists and structs span one line per element, zero-valued fields are omitted, and public constants replace literal TLS versions, cipher suites, statuses and priorities. See the [migration guide](docs/traefik-migration.md).

- Generated migrations emit each source middleware and transport once, as a function named after its source, such as `securityHeaders()` or `backendTransport()`. Rate limits used by two or more helpers call a shared `makeRateLimit`, `makeHostRateLimit` or `makeHeaderRateLimit` constructor with a named `rateLimitSettings` value. Routes from one router that differ only by host list them in `Hosts(...)`, `noop@internal` handlers call `migrationNoop()`, and simple file pools call `makePool(address, transport)`.

### Fixed

- With `PrioritizeRoutes`, `FB001` reports only Docker routes and refusals at or below the catch-all's priority. It also treats `MatchPrefix("/")` as a catch-all and ignores `MatchExact("/*")` and routes constrained by `PeerIPs`. See [terminal native routes](docs/routing.md#terminal-native-routes).

- `Lint` reports `HC001`, `LB001` and `TLS002` in pool-name order on every run.

## [0.12.0] - 2026-10-31

### Added

- Translate Traefik ingress policy, security headers and method-specific redirects. Compose complete middleware chains with mandatory bindings on guarded route candidates, infer unambiguous Docker services, and report concrete routing, TLS, DNS and health differences. Generate native ordered middleware, conditional redirects, path operations, response encoding, body buffering, scoped TLS and ACME options, DNS propagation controls, health and rate-limit policies and file access logs. See the [migration guide](docs/traefik-migration.md).

- Add `IngressPolicy` for listeners. It replaces untrusted forwarded headers with direct-peer values, normalizes and sanitizes paths before routing, and keeps, deletes or rejects header aliases. See [listener ingress policy](docs/production.md#listener-ingress-policy).

- Add route selection controls: `MatchExact`, byte-prefix `MatchPrefix`, `Route.Priority` with `Config.PrioritizeRoutes`, `Route.PeerIPs` for the direct connection address, and `Route.OnListeners` with `Listener.Name`. `Route.ProxyToDiscovered` selects a Docker pool from the current discovery generation, and `Route.WithOuter` prepends middleware to a route's chain.

- Add the `InOrder` and `OnListeners` middleware groups and the `PrefixPath`, `ReplaceEscapedPath`, `RewriteEscapedPath` and `StripBytePrefixes` path middleware.

- Add `RedirectScheme` and `RedirectRegex` middleware, `RedirectNonGET` statuses for redirect routes and listeners, `Listener.RedirectStatus`, and `.OnHTTPS()` for response-header operations. See [redirect methods and HTTPS headers](docs/routing.md#redirect-methods-and-https-headers).

- Add `EncodeResponse` for gzip, Brotli and zstd with Traefik-compatible negotiation, media-type filters and a minimum body size. See [response encoding](docs/production.md#traefik-compatible-response-encoding).

- Add `BufferBodies` for request and response buffering with spill files and a retry expression. Each route admits `MaxInFlight` buffered requests, 128 by default, and every admission reserves its maximums from `RequestBuffers.BufferBodiesBudget`, 1 GiB by default across the server. Zero maximums become 8 MiB. Lint reports `RBF002` when one middleware's reservation exceeds the budget. See [per-request body buffering](docs/production.md#per-request-body-buffering).

- Add rate-limit `Burst`, `Reserve`, `ExpireIdle`, `EvictOldest`, `FromHeader` and `SelectIP`, plus the `PeerIP` and `RequestHeader` keys.

- Add `TLSPolicyFor` for per-SNI protocol, cipher and strict-SNI policy, the `TLSPolicy.StrictSNI` and `TLSPolicy.Identity` fields, and `AutoTLSConfig.KeyType` for EC256, EC384 and RSA leaf keys on HTTP-01 and DNS-01 sources.

- Add DNS-01 propagation options for authoritative nameserver checks, explicit discovery resolvers, requiring every recursive resolver, and disabling checks.

- Add health-check `Method`, `Headers`, `Redirects` and `ResolvePath`, passive-health `ResetOnSuccess` and `HoldDown`, `RejectUnhealthy` on `Pool` and `PoolPolicy`, and `Pool.AllowEmpty`.

- Add Docker `RouterConstraints` and `DefaultListeners` to enforce router entrypoints, and `BindUpstream` and `BindHandler` to let routers select a declared upstream or application handler.

- Add `CommonLog`, `LogFile`, a bounded access-log queue through `Buffer`, and a `Ping` handler that answers 503 after shutdown starts. See [observability](docs/observability.md).

- Add configurable programs and Go callback sessions to the HTML rewriting research engine, with native/Wasm comparisons, resource limits and cleanup tests. See #114 for HTTP and public API integration.

### Changed

- Include the listener name in response cache keys.

- Reject a TLS 1.2-only cipher list that cannot authenticate the leaf key type of a pinned HTTP-01 or DNS-01 source during `Resolve`.

- Add `github.com/klauspost/compress`, `github.com/miekg/dns`, `github.com/vulcand/oxy/v2` and `golang.org/x/time` as direct dependencies.

### Fixed

- `Compress` adds `Accept-Encoding` to `Vary` only when no existing token names it.

### Security

- Update `github.com/go-jose/go-jose/v4` to v4.1.6 in the Traefik compatibility oracle.

## [0.11.0] - 2026-10-28

### Added

- Add a `statute` command with contextual help for `migrate traefik`, repeatable input flags and required output arguments. Help exits successfully without reading configuration or creating files.

- Audit Traefik static files, file-provider configuration and Compose labels offline, with deterministic Go configuration and value-free field reports. Translate listener/TLS/ACME policy, middleware registrations, file pools and combined Docker pool policies. Preserve secret references with fail-closed startup bindings; distinguish deferred material validation from canonical resolution, lint, export and source-topology checks. Emit guarded candidates with concrete findings for incompatible redirect, prefix, buffering and retry behavior.

- Add scheduled and manual Go image mirroring. Discover source tags automatically, including new versions and variants, with optional explicit tags and configurable sources, destination and username. Fall back between source registries during discovery, digest resolution and copying. Resolve manifests independently of the runner's platform, preserve all architectures and source digests, and pull the latest stable Skopeo image each run. See the [image mirror guide](docs/go-image-sync.md) for operation.

### Changed

- Allocate RequestBuffer memory on demand so small uploads do not reserve the full route maximum. Size initial allocations from known body lengths, start unknown-length bodies with at most 512 bytes, and charge both allocations during growth. Preserve strict body limits, shared server budgets, trailer replay and reader lifetimes. See the [request buffering guide](docs/request-buffer.md) for growth headroom requirements.

### Fixed

- Invalidate the previous Docker backend as soon as discovery observes an external stop. A new activation now waits for a fresh backend before reporting readiness, preventing a race that could return `503` after a successful readiness check. Regression tests cover TCP, HTTP and Docker health readiness with both ready and pending-idle workloads.

## [0.10.0] - 2026-10-28

### Added

- Add `RequestBuffer(maximum).MemoryThreshold(threshold)` to read complete uploads before calling the next handler. Set shared memory and disk budgets through `Config.RequestBuffers`. One server manager enforces those limits across listeners, static routes, fallback routes and Docker configurations, including readers still running from a previous configuration. The default allows 64 MiB of memory and 128 open buffers; writing to disk requires both an existing storage directory and a disk budget.

- Reject uploads exceeding the route maximum with 413, and unavailable buffer capacity or failed storage operations with 503 and `Cache-Control: no-store`. Preserve completed trailers and replay readers through Retry, Timeout, native transports and shutdown. Support named Docker middleware and expose the route policy and server limits in export, graph and lint (`RBF001`). See the [request buffering guide](https://github.com/kjanat/statute/blob/v0.10.0/docs/request-buffer.md) for configuration, ordering and storage requirements.

### Changed

- Update Brotli to v1.2.7 and the e2e observability collector to v0.164.0. Refresh the example Go container digest, mise-action to v5.2.4 and Tombi to v1.9.7.

- Update the opt-in HTML-rewriting research toolchain to Rust nightly-2026-10-28 and refresh its dependency lockfile.

### Security

- Update `golang.org/x/net` to v0.62.0 across the main module, HTML-rewriting research module and Traefik compatibility oracle for its HTML parsing and rendering security fixes.

Known limitation: the Docker timing concern documented in the [v0.8.1 release notes](https://github.com/kjanat/statute/releases/tag/v0.8.1) remains unresolved. Successful reruns and nightly checks do not establish that its cause is fixed.

## [0.9.0] - 2026-10-26

### Added

- Add `ClientAuthFor` to require client certificates for selected SNI hostnames while allowing direct access to other names on the same HTTPS listener. Apply the selected policy to TCP and HTTP/3, and reject HTTP requests selecting a different authentication policy from connection SNI. Permit connection reuse across equivalent policies with the same mode and loaded CA certificate set, independent of declaration grouping or file paths. Preserve listener-wide `ClientAuth` as the default for unmatched names.

- Add Statute branding, browser icons, and a refreshed API reference site that rebuilds after successful release verification.

### Changed

- Refresh the opt-in HTML-rewriting research harness to patched LOL HTML v3.0.2 and Rust nightly-2026-10-26. Preserve the parser ownership patch and source-provenance checks.

- Refresh pinned Go container images and CI tooling, including actionlint v2 and mise-action v5.2.3.

Known limitation: the Docker timing concern documented in the [v0.8.1 release notes](https://github.com/kjanat/statute/releases/tag/v0.8.1) remains unresolved.

## [0.8.3] - 2026-10-22

### Changed

- Refresh Go tooling dependencies, the Traefik compatibility oracle to v3.7.16, the observability test collector to v0.163.2, and CI tooling.

### Security

- Set the preferred Go toolchain to `go1.27.3` for its `crypto/x509` security fix. Retain the Go 1.27 language requirement; consuming applications must rebuild with Go 1.27.3 or newer.

- Update quic-go to v0.64.1, including incremental HTTP/3 header-block allocation that limits allocation before frame data arrives.

Known limitation: the Docker timing concern documented in the [v0.8.1 release notes](https://github.com/kjanat/statute/releases/tag/v0.8.1) remains unresolved.

## [0.8.2] - 2026-10-10

### Changed

- Update OpenTelemetry to v1.47.0, HTTP instrumentation to v0.72.0, Brotli to v1.2.6, and the Moby API and client to v1.56.1 and v0.6.2. Refresh `golang.org/x` dependencies and synchronize the local replacement consumers' module graphs.

- Update the Traefik compatibility oracle to v3.7.14 and the e2e observability collector to v0.162.0. Refresh development and research dependency locks and pinned images.

### Fixed

- Use the installed `dprint` executable in Make and Zed, retaining `kprint` as an interactive shell alias. Remove the obsolete executable rename and post-install command.

- Disable Renovate self-updates for in-repository modules that replace Statute with the local checkout, and exclude the vendored RFC HTML references from dependency scanning.

### Security

- Reject empty or invalid request Host values under the default `ClientHost` upstream policy before backend selection, preventing HTTP/2 authorities that Go's HTTP/1 transport would erase from reaching a backend's default virtual host. Constrain credential-free active-health redirects to the selected backend origin as well as mTLS probes.

Known limitation: the Docker timing concern documented in the [v0.8.1 release notes](https://github.com/kjanat/statute/releases/tag/v0.8.1) remains unresolved. Passing subsequent checks does not establish that its cause is fixed.

## [0.8.1] - 2026-10-10

### Changed

- Set the preferred Go toolchain to `go1.27.2` across modules while retaining the Go 1.27 language requirement.

- Use mise for CI and local tool installation.

- Build e2e actors with the digest-pinned Go 1.27.2 Bookworm Official Image from ECR Public and obtain the observability collector from OpenTelemetry's GHCR distribution, removing Docker Hub's anonymous pull limit from those acquisitions. Preserve the existing distroless runtime image; registry availability remains a test prerequisite, with no fallback or new credential requirement.

### Fixed

- Count interrupted upstream response bodies once per passive-health attempt without counting client cancellations or response transformation failures.

- Recommend redirect-only HTTP companions for ACME listeners requiring client certificates; preserve intentional listener-level authentication scope.

- Bind SLC100 early-startup rollback exemptions to the actual selected deferred method, its complete receiver storage path, and the exact published server and completion identities. Unknown identities and unsupported value-owned copies receive no exemption. SLC100 checks local storage identity within its modeled startup and rollback patterns.

- Protect unpushed commits during merged-worktree cleanup and separate e2e reachability evidence from client-certificate rejection.

- Separate CI formatting and linting while requiring both checks; avoid mixed Go toolchains during formatting and tidy local replacement consumers in Renovate dependency updates.

### Security

- Update `golang.org/x/net` to v0.60.0 across consuming modules for its security fixes.

- Enforce route response-header operations on native proxy upgrade handshakes, including cookie removal, while preserving bidirectional streaming and isolated policies on shared upstream pools.

- Prevent informational 101 responses from suppressing final HTTP/2 or HTTP/3 statuses. Reject invalid native upstream informational upgrades before downstream commitment.

- Reject configured upstream and health-probe Host values that Go would silently discard, and constrain redirect query substitutions to prevent accidental authority injection while preserving explicit host templates.

- Reject hoisted request-header operations that can replace BasicAuth credentials, including indirect Authorization mapping through RequestID. Invalid assembled Docker chains refuse affected routes without disabling healthy siblings.

- Restrict mTLS health-check redirects to the selected backend origin, preventing a backend from presenting the pool's client identity to another destination. Prohibited redirects count as failed probes; same-origin redirects and explicit probe status policies retain their behavior.

- Normalize direct-client IP attribution independently of source ports, preserving rate-limit debt and IPHash affinity across reconnects. Direct-peer access logs now record port-free IP addresses.

- Bind the development Compose metrics port to host loopback, limiting exposure of unauthenticated metrics, profiling and workload diagnostics.

- Omit Cloudflare DNS-01 API tokens from configuration exports and direct resolved-model JSON encoding while preserving runtime authentication. Rotate tokens exposed in older snapshots or CI artifacts.

- Bound response-trailer metadata processing by deduplicating names and scanning headers once per removal stage, preventing repeated declarations from multiplying work in buffered replay, compression, and 406 responses.

- Synchronize RequestID publication across timed-out handlers and keep its downstream header mutations private, preventing races with listener access logging. Preserve live request trailers and select Retry attempt IDs from the original inbound headers.

- Apply configured read, write, idle, header-read and header-size limits to health and metrics listeners.

Known limitation: the initial CI run for [#200](https://github.com/kjanat/statute/pull/200) returned 503 in `TestDockerPeriodicRefreshDiscoversExternalStopWithoutEvent`. The identical-code retry and nightly regression, repeated smoke, and soak checks passed. The cause remains unconfirmed; these passes do not establish that the Docker timing concern is resolved.

## [0.8.0] - 2026-10-08

This release adds native fallback routes and closes the cache, middleware, and Docker policy gaps tracked in [#152](https://github.com/kjanat/statute/issues/152). It introduces finite resource defaults and stricter configuration validation. Review the [upgrade guide](https://github.com/kjanat/statute/blob/v0.8.0/docs/upgrading-to-v0.8.md) before upgrading from v0.7.x.

HTML rewriting remains a separate, opt-in research module. This release does not provide a public HTML-rewriting API; production integration continues in [#114](https://github.com/kjanat/statute/issues/114).

### Added

- Add `Config.FallbackRoutes` for native terminal routing after ordinary routes and Docker discovery, including its refusals. Reuse existing matchers, actions, middleware, and shared upstream pools without intercepting matched error responses; retain `Fallback` as the final application handler. Export, graph, and lint expose the separate terminal table.

- Make the research HTML-rewriting engine opt-in with the `statute_htmlrewrite` build tag; verify that disabled binaries exclude wazero and the embedded Wasm, and reject engine construction with a rebuild instruction.

- Add a six-variant Binaryen research comparison with artifact verification, real-parser cancellation timings, rotated benchmarks, and paced HTTP/memory measurements on amd64 and arm64.

- Add a research HTTP load probe comparing passthrough, streamed HTML rewriting, and buffered ETags with native-verified bodies, paced clients, latency percentiles, and separate-server RSS measurements. Extend the engine memory probe to larger dense/sparse documents.

- Add local RFC Editor HTML references with explicit refresh tooling, source/checksum provenance, and offline verification for HTTP protocol work.

- Add a private HTTP HTML-rewriting experiment with explicit per-route fail-open/fail-closed policy, bounded fresh instances, and streaming/disconnect/shutdown tests. Exercise real Statute cache, retry, and compression in a separate process; verify that fail-open bypasses are not cached and subsequent requests can recover to rewritten cache entries.

- Add a parser-independent Wasm cancellation reproducer with equivalent loop-shape benchmarks and active-call interruption/isolation tests. Record checkpoint-density costs separately from cancellation-trigger scheduling delay without weakening HTML engine safety settings.

- Extend HTML-rewriting research with execution-phase timings, cancellation-cost controls, Linux sustained-memory probes, and SIMD/initial-memory comparisons. Preserve the default engine policy while recording measured costs and limits.

- Add an isolated LOL HTML/Wasm research harness with streaming, native-parity, resource-limit, and instance-isolation checks. Profile and reduce callback overhead with typed host calls, bounded output batching, and stream-owned function handles. Record native/Wasm benchmark samples and the remaining work before any HTML-rewriting API can ship.

- Add parser-private matcher scope identity and retirement hooks to the research engine, with native/Wasm trace parity. Preserve end-token ownership for implicitly closed descendants through a pinned, vendored LOL HTML patch and explicit upstream-refresh tooling. Configurable programs and Go callbacks remain unimplemented.

### Changed

- Set the preferred Go toolchain to `go1.27.1` across modules while retaining the Go 1.27 language requirement.

- Bound each Timeout instance to an 8 MiB response body, 64 MiB body-allocation budget and 128 active producers by default, configurable with `MaxResponseBody`, `BufferBudget` and `MaxInFlight`. Retain capacity through late producers and slow replay; return 502 for oversize and 503 for capacity exhaustion. Preserve deadline/cancellation behavior and successful trailers, discard informational statuses, and make HTTP/2 Push explicitly unsupported inside Timeout.

- Bound Retry request-body allocations with a separate, configurable `RequestBufferBudget` (64 MiB default). Preserve single-attempt passthrough on exhausted capacity or oversize; account for growth, concurrent reads and buffers retained by timed-out handlers or asynchronous upstream transports without changing response-budget failures.

- Bound each Cache instance to 1,024 entries, 8 MiB per response and a 64 MiB allocation budget, configurable with `MaxEntries`, `MaxResponseBody` and `BufferBudget`. Account for concurrent misses, metadata, variants, growth and slow readers; retire expired entries across keys. Stream oversized or capacity-constrained responses without storing them, preserving status and trailers.

- Bound RateLimit to 65,536 retained keys per compiled middleware instance, configurable with `MaxBuckets`. Preserve existing token debt under key churn and return a non-cacheable 503 when a new key cannot obtain capacity; retain normal 429 behavior for existing clients.

- Bound ETag and Retry response bodies to 8 MiB by default, with a 64 MiB body-allocation budget per middleware instance. Add configurable `MaxResponseBody` and `BufferBudget` builders; return 502 for oversize and 503 for exhausted capacity without delivering partial producer responses. Cache has separate storage and buffering limits; other middleware-owned allocations remain outside these response budgets.

- Reuse a native Docker Engine client for e2e container operations and batch repeated network observations inside the client actor. Keep Compose topology declarations, preserve observation-only workload checks, and fail explicitly on unsupported daemon selection or cleanup errors.

- Require complete selected CI and CodeQL matrices before PR auto-merge, including conditional research jobs and dynamically discovered fuzz targets. Validate documentation links before wiki publication and group automated comment findings into one review.

### Fixed

- Preserve transport-exposed request trailers through listener and middleware clones, native proxying and research rewriting. Publish final values only after successful body EOF; retain streaming trailer framing on private upstream requests, including empty HTTP/3 bodies and Retry replay.

- Honor origin cache freshness with `s-maxage`/`max-age`/`Expires` precedence, corrected `Age`, and the configured TTL as a residence ceiling. Count buffering and delivery time, prevent route header operations from extending origin freshness, and delegate request freshness constraints without reusing or replacing entries.

- Isolate cached original/rewritten targets, URL schemes, and downstream TLS. Prevent native proxy cache reuse across Connection-driven header stripping, forwarded-header variants, and late tracing or credential injection; preserve route-local policy across shared pools, retries, and Docker generations.

- Refuse Docker registrations with invalid timeout, rate-limit or compression hints. Validate each contribution before serving-service merging while preserving healthy siblings and workload ownership. Reject rates that underflow to zero requests per second.

- Bypass response caching for GET/HEAD bodies, unknown body lengths, transfer encodings, and request trailers without consuming the request body. Preserve empty HTTP/1 and HTTP/2 caching; bypass all HTTP/3 requests because late unannounced trailers cannot be excluded before lookup.

- Preserve unrelated trailers on buffered ETag responses over HTTP/1.1, including Cache, Retry, compression, and RequestID compositions. Omit synthetic-render trailers on HEAD and conditional bodyless responses.

- Reject multiple RequestID middleware in one route, including fallback routes and assembled Docker default/named chains. Refuse conflicting Docker routers without dropping healthy siblings.

- Apply route response-header operations to normal empty responses; preserve hijacked connection ownership after upgrades.

- Reject response `Content-Encoding` Set/Add/Remove operations and RequestID output on routes using compression, including fallback routes and assembled Docker middleware chains. Prevent compressed bytes from being sent with missing or false coding metadata; refuse invalid Docker routes while preserving valid siblings.

- Respect Accept-Encoding qualities, wildcards, and explicit exclusions against the actual response. Preserve acceptable origin codings, reject unavailable successful representations with an empty 406, reject malformed preferences with 400, and keep encoding-aware Cache/ETag behavior independent of middleware order.

- Stabilize compressed ETags across GET and HEAD by deferring intermediate codec flushes inside buffered ETag renders. Preserve progressive flushing on ordinary compressed streams.

- Remove origin representation trailers when compression changes the response bytes; retain unrelated trailers and preserve trailers on no-transform bypasses.

- Honor case-insensitive custom-transport headers when checking HTML rewrite eligibility, including duplicate content types, encodings, ranges, and trailer declarations.

- Generate HEAD ETags by rendering the inner GET representation and suppressing body delivery. Evaluate original read conditions after hashing, preserve Cache ordering, distinguish encoded strong validators from weak identity validators under compression, and retain one external request observation. Remove stale compressed lengths, suppress compressor output on bodyless responses, and preserve already-encoded, partial, and no-transform responses.

- Keep cached representations distinct by Vary, including hoisted route headers and identity/compressed variants. Delegate conditional, range, no-cache, no-transform, and malformed cache-policy requests downstream. Never retain partial responses or wildcard/invalid Vary; preserve existing no-store behavior.

- Reject manual representation-header injection during private HTML experiment configuration. Allow compatible removal and unrelated response headers without overriding configuration silently or blocking downstream compression.

- Record aborted responses in access logs and request metrics while preserving stream cancellation. Retain the committed status, use status zero for pre-header aborts, and expose body-byte counts and bounded abort/body-I/O-error signals. Keep status filters authoritative and retain optimized body-copy delegation.

- Abort HTTP/3 proxy streams when an upstream body fails after headers have been sent. Preserve truncation errors for clients of both built-in proxies and custom reverse-proxy handlers.

- Correct HEAD metadata and request/response `Cache-Control: no-transform` handling in the private HTML-rewriting experiment. Omit original representation metadata for eligible HEAD responses without reading content or allocating a rewriter. Parse quoted cache extensions without inventing directives, and apply the route's explicit failure policy to unreadable cache directives before consuming HTML.

- Honor request and response `Cache-Control: no-store` before storing response-cache entries, including route-added response headers. Preserve fail-open HTML-rewrite delivery without retaining bypassed responses; later requests can recover and cache successfully rewritten output.

### Security

- Preserve each Docker route's native middleware hints when containers share a service. Coalesce identical predicates only with equivalent resolved policies; refuse conflicting predicates without dropping healthy sibling routes or changing shared backend ownership.

- Prevent rejected Docker routes with parsed matchers from falling through to broader or equally specific public routes, including authentication-chain conflicts. Preserve more-specific healthy routes, static-route priority, and mutation quarantine; keep unparseable rules' widened refusals fallback-only.

- Reject RequestID output fields reserved for HTTP framing, representation, validators, caching, and state/security, regardless of other middleware. Preserve Authorization/Cookie credential writers and their cache bypass. Restore the current response ID across origin overwrites, cache replay, and late buffered writes; exclude identity trailers. Explicit route response-header operations retain precedence.

- Isolate certificate-bearing requests from shared response-cache entries, including optional and application-verified TLS client certificates. Preserve anonymous HTTPS caching and listener authentication policy.

- Require RequestID before enabled Cache, running identity mapping on every request before cache selection. Keep RateLimit ordering explicit: before Cache counts all requests, after Cache counts misses.

- Preserve CORS Origin variance through cache selection, Retry/ETag buffering, and raw response-header edits. Keep origin-specific representations separate and retain repeated producer Vary fields.

- Prevent reuse of response no-cache without validation by declining storage, including qualified directives and route-added policy. Preserve origin restrictions through response-header removal or replacement.

- Prevent cross-client response-cache disclosure: bypass shared cache lookup and storage for Authorization/Cookie requests and routes whose RequestID writes those headers. Never store private or Set-Cookie responses, including hoisted header projections. Preserve anonymous public caching without sharing authenticated responses or session cookies.

- Reject enabled Cache before AllowIPs or DenyIPs, closing the warm-cache client-IP policy bypass. Preserve declared order and refuse only affected Docker routers when separately registered chains form an unsafe combination.

## [0.7.2] - 2026-09-29

### Changed

- Update Go dependencies, including gRPC 1.84.0, quic-go 0.63.0, OpenTelemetry 1.46.0, Brotli 1.2.5, and the Go networking, cryptography, and analysis packages. Synchronize the Traefik oracle dependencies while retaining the Kubernetes-compatible kube-openapi revision.

### Fixed

- Request exact-version indexing directly from pkg.go.dev before release verification, and avoid cached version-list responses while polling.

## [0.7.1] - 2026-09-29

### Fixed

- Fix premature settlement assertions in Docker lifecycle tests by waiting for the required published routing state. Add deterministic coverage for unrelated publications, publication during predicate evaluation, already-published state, and missing-publication deadlines.

## [0.7.0] - 2026-09-29

### Added

- Add upstream mutual TLS through `Transport.ClientCertificate`, with paired `CertFile` and `KeyFile` paths. Proxy attempts, retries, and active health probes share the pool-owned client identity, including Docker services configured through `PoolPolicy`. Resolve validates the paired paths without reading files; pool construction loads the certificate and key and fails closed on invalid material. Export and graph include the configured identity paths.

- Add `Route.Hosts(...)` to expand one declaration into ordered single-host routes during resolution. Preserve all four actions, client-IP matchers, per-route middleware state, and existing `Host(...)` behavior. Reject empty host lists or entries, case-insensitive duplicates, and mixed `Host`/`Hosts` calls; export, graph, and lint describe the concrete expanded routes.

- Add `CloudflareTrustedProxy()` to fetch Cloudflare's IPv4/IPv6 ranges at startup and periodically refresh them using provider cache lifetimes, only when a listener uses the policy. Replace complete validated pairs atomically, keep a consistent policy throughout each request, and retain the last valid ranges on refresh failure with a warning. Generate and embed a fallback for startup outages; `CloudflareCIDRs()` exposes that offline snapshot and explicit `TrustedProxy` CIDRs remain available. Keep Cloudflare TLS/ACME behavior separate.

- Add optional `CloudflareTrustedProxy().FallbackSnapshot(...)` for application-owned embedded fallbacks and `cmd/cloudflare-snapshot` for explicit consumer `go generate` workflows. Validate snapshots strictly, reject conflicting shared-source fallbacks, and preserve startup/periodic refresh without requiring consumer generation or vendoring. Sync the generated file and, on Unix, its parent directory after replacement; report post-replacement durability failures explicitly.

- Add a runnable on-demand Docker example with persistent mutation storage, HTTP readiness, and cold POST/idle-stop/reactivation instructions. Extend workload regression coverage to verify original request preservation across readiness and count actual Docker start API calls during concurrent cold requests.

- Expose Docker workload lifecycle counters as `statute_docker_workload_*` metrics and coherent JSON snapshots at `/debug/workloads` on the existing private metrics listener. Service totals survive container replacement; incarnation-scoped state, readiness duration, waiters, safe failure codes, and retired mutation owners remain distinct. Recovered owners without a current service grant are redacted, and conflicting metrics paths fail validation.

- The `statutelifecycle` analyzer now enforces Docker workload mutation ownership. Typed `StartContainer` and `StopContainer` calls stay inside their canonical bounded, binding-aware boundaries; durable stop persistence must dominate mutation; and stop settlement must retain its durable-delete, owner-revalidation, generation-fence, and republication sequence. Additional checks protect monotonic uncertainty, terminal evidence, and phase quarantine, including grant retirement and alias/control-flow bypasses. Ordinary workload transitions cannot reopen an unresolved owned stop. Provider shutdown may cancel bounded calls while durable ownership survives for recovery. Focused analyzer fixtures keep these static architecture checks separate from runtime interleaving tests.

- `Docker().Workload(name, policy)` grants on-demand activation for one exact Docker-discovered service identity: a routed request starts the stopped container, waits until readiness is positively established, and proxies, and after `IdleAfter` without in-flight requests, WebSockets, or streams statute stops it again. `Docker().Storage(path)` supplies the required persistent, Docker-endpoint-bound outstanding-mutation registry. Discovery retains stopped containers named by a policy, so their routes keep matching and the gate holds arriving requests; the backend address materialises once the container runs, and waiters are served through the pool generation current at readiness. Activation is single-flight on the provider run's context and runs to completion for the waiters that remain, while a failed or timed-out activation answers every waiter `503` with `Retry-After`, stops the container it started, and spaces retries with an exponential backoff that survives stopped-container recreation; positive external-repair evidence may clear it early. A running container still has to prove readiness: the container's `HEALTHCHECK`, a TCP connect (the default without one), or `HTTPReadiness(path)` over the pool's own transport. A manual start enters the readiness gate and idle policy. An externally stopped workload reconciles to dormant and reactivates on the next request, while statute's own shutdown leaves workloads untouched. One Statute process must remain the sole lifecycle authority; rolling overlap is unsupported. The policy requires a one-to-one service and container pair and a label selects only within the grant; the resolved model, JSON export, and `-graph` carry it, and the e2e regression tier proves the cold-start cycle against a real Docker Engine.

- Listener-scoped downstream mTLS through `statute.ClientAuth`: request, require-any, verify-if-given, and require-and-verify modes map directly to `crypto/tls` and cover every SNI source plus HTTP/3 on the listener. `Resolve` stays pure while validating shape and normalizing `resolved.Listener.ClientAuth`; server construction loads CA bundles before listeners open and fails closed on missing or malformed material. A mode requiring a certificate suppresses TLS-ALPN-01, whose validator presents none; an automatic ACME source then requires a plain HTTP listener for fallback. Export and graph expose the policy, `TLS007` warns when a mode does not guarantee a CA-verified peer, and access logs record the subject and SANs of verified client certificates without making certificate identity a route matcher. Black-box coverage proves accepted and rejected handshakes over HTTP/1.1, HTTP/2, and HTTP/3.

- `Docker().PoolPolicy(name, policy)` attaches code-owned transport, upstream Host, active-health, and passive-health settings to one exact Docker-discovered service identity while Docker continues to supply its changing backends, strategy, and routes. The four fields are authoritative, including their zero values; malformed values fail `Resolve`, an unmatched key produces a deduplicated provider warning, and policy cannot leak between services or into router middleware. The normalized map is carried by `resolved.Docker.PoolPolicy`, exported as JSON, rendered as Docker policy nodes in `-graph`, and inspected by `HC001` and `TLS002`. Matching policy is applied before the pool fingerprint, so a change replaces the generation-owned handler while an identical policy preserves its connections and health state; proxy requests and active probes still share the same transport and Host precedence.

- `Transport.ResponseHeaderTimeout` bounds how long each proxy attempt waits for an upstream to begin responding after the request has been written, without limiting response-body transfer. It is pool policy shared by every route using the transport; active probes retain their explicit overall health-check timeout, though the shared transport may end their header wait sooner. Empty keeps Go's default of no response-header timeout. The value is parsed like the other transport durations, rejects negative values, and has no Docker label form.

- `Config.Fallback` serves the requests that neither the static routes nor the current Docker generation matched. A hostless `Match("/*")` route could not express this: static routes are consulted before Docker's dynamic routes, so a catch-all route shadows every discovered one, and a deployment whose routing comes from container labels had no way to answer misses with its own 404 page, maintenance notice, or redirect. The handler is the router's terminal stage: static routes, then the Docker generation's routes and mutation quarantines, then its tombstones, then the fallback. Unset, it leaves the previous terminal `http.NotFound` in place. It is not a route: no matcher, no route middleware. Listener wrapping still covers it, so its status reaches the access log and the metrics, and a pending ACME HTTP-01 challenge response still answers ahead of it. An automatic source absorbs the whole challenge namespace, while a pinned HTTP-01 source answers only its pending tokens and passes other paths through to the router, which may still match them against a static or Docker route; they reach the fallback only when those tables and the tombstones miss too. The resolved schema carries the handler with a `HasFallback` marker standing in for it in the JSON export, and `-graph` renders it as one node reached from the content listeners. A fallback that is a non-nil interface wrapping a nil handler is a startup error, matching `Handle`. `-lint` closes the loop with `FB001`, a warning on the one shape that defeats the feature silently: a hostless `Match("/*")` route with no `ClientIPs`, declared in a config that also configures Docker or a fallback, which answers first for every request and leaves both tiers behind it permanently unreachable.

  A Docker registration whose routes were dropped does not reach it; a Traefik router or a container's native `statute.*` labels can both be discarded. An unreadable rule, a reference to a middleware chain that was never registered, an unbuildable pool, a container with no reachable address: each discards a routing decision the labels declared, and each used to end in the terminal 404. With a fallback configured, that traffic falls through into operator code, typically a catch-all proxy to the very same container, serving unauthenticated the traffic the dropped auth middleware was protecting. A **tombstone** matches dropped registrations: no upstream, no middleware, one fixed 404 answer, dispatched after the discovered routes and before the fallback. A deployment without a fallback sees no change at all.

  A tombstone covers everything the dropped router could have matched, never less. Constraints statute cannot represent are dropped; ``Host(`admin.example.com`) && ClientIP(…)`` thus refuses all of `admin.example.com`; a disjunction is a union of its branches: ``Host(`a.example.com`) || ClientIP(…)`` cannot be narrowed at all; and a rule statute cannot read leaves the global tombstone that refuses every unmatched request in that generation and disables the fallback until the labels are fixed. Traefik `PathPrefix` is a byte prefix: `/api` matches `/api-secret` on both serving Docker routes and tombstones; statute `Match("/api/*")` stays segment-aware. Traefik `Host()` keeps the configured spelling and folds one trailing FQDN dot on the rule or the request, without changing static or native statute host semantics. `Host("*")` / `Host("*.example.com")` and `Path()`/`PathPrefix()` arguments with `%`, placeholders, or regexp syntax are rejected and tombstoned. Native and Traefik matchers compile to one IR so mixed generations share one dispatcher. A second, deliberately tolerant reading of the rule beside `ParseRule` preserves usable sibling constraints when the strict parser rejects a rule; a differential fuzz target holds the two readers together. A router with no rule leaves no tombstone; Traefik matches nothing without one. Neither does a container that opted out, nor one `ExposedByDefault` registered that carries no `statute.*` label of its own. An `enable` value that cannot be parsed is not an opt-out: the intent could not be read, the routes are discarded anyway, and the envelope is what stands between that traffic and the fallback. Every tombstone is logged with the traffic it now refuses and with whatever named the drop; the container and router for a label-stage drop, or the service for a pool-stage one. The generation's standing refusal is announced again whenever it changes; a repaired rule that later regresses announces the fallback's new disablement.

- The `-lint` rule set has a reference table in `README.md`: every code with its severity, the resolved-config path it reports, and what makes it fire. `OBS002` appeared in no documentation at all before this, and eight further codes only in a changelog entry for an old release. `-graph` and `-lint` join the documented CLI flags too. A test reads the codes out of `lint.go` and the rows out of the README and fails on any disagreement in either direction, so a new rule cannot ship undocumented and a retired one cannot leave a stale row.

- `make fmt-check` gates Go formatting drift, and `make lint` and the CI lint job now run it. Both `gofmt` and the `goimports` tool pinned in `go.mod` use the active Go toolchain's printer; `goimports -local statute.kjanat.dev` additionally preserves the stdlib, external, and local import groups. Dprint invokes that same pinned tool. Removing golangci-lint's formatter block avoids its vendored printer, which could disagree with the toolchain in both directions and leave no formatter output that satisfied every gate.

### Fixed

- Isolate Docker E2E discovery with explicit infrastructure opt-outs and project-scoped route/service identities. Synchronize workload scenarios through read-only lifecycle checkpoints before issuing traffic or the next external mutation; exercise created-before-running discovery and retain adoption, settlement, and diagnostic counter assertions without timing-dependent content polling. Reject unsupported multi-server Docker fixtures before startup to preserve single-writer workload ownership.
- Resync Docker discovery after every successful event subscription, including initial connection and reconnects, so changes between a listing and subscription are discovered even with periodic refresh disabled. Document single-writer workload ownership: external stops do not disable demand activation, external starts still pass readiness and idle policy, and neither can clear an unresolved owned stop. Transition diagnostics explain the chosen action without guessing external intent.
- Keep issued Docker stops bound to the predecessor's immutable ID after container replacement and name reuse. Retired mutation ownership now survives loss of route eligibility, and ordinary phase transitions cannot release unresolved stops.
- On-demand Docker stops now persist immutable container ownership before mutation and recover it before route publication. Recovery quarantines only the recorded contribution through terminal settlement, including relabels, replacements, shared services, lost responses, and server errors. A fresh definitive rejection proves non-application; after ambiguity, only stopped or missing-ID evidence settles. Terminal settlement durably clears ownership and republishes routes without mistaking a rejected cleanup's still-running container or a stale pre-transition Docker snapshot for an external repair, so activation backoff remains intact.
- Workload route publication now atomically fences lifecycle observations through the generation swap, every tied quarantine requires its own same-service healthy contributor, and successful activation or rejected-stop waiters reserve request activity before idle starts. Shutdown also cancels outstanding Docker stop and inspect calls within `Shutdown.GracePeriod` while retaining uncertain mutation ownership for restart recovery.
- Workload mutation registry writes no longer hold workload or reconciliation locks during filesystem synchronisation. Settlement captures and revalidates the exact stop and immutable binding around durable I/O; provider-lifetime-unique binding keys prevent a recovered old stop from invalidating a concurrently published same-service successor.
- Docker Traefik matching keeps the configured `Host()` spelling, so ``Host(`example.com.`)`` matches `example.com..` the way Traefik does, and ``Host(`0.`)`` is no longer treated as a subset of ``Host(`0`)``. `Host("*")` / `Host("*.example.com")` and `Path`/`PathPrefix` arguments containing `%` are rejected and tombstoned: a literal star or encoded path would miss Traefik's traffic into Fallback. Matcher arguments require commas, matching Traefik's parser. Native `Match` and Traefik rules compile to one matcher IR so mixed generations absorb and dispatch on the same kinds.

## [0.6.0] — 2026-08-26

### Added

- A black-box end-to-end lane under `e2e/` runs the compiled binary in Docker across all four server/client topologies with independent origin and client processes, full-mesh per-edge assertions from structured client reports, and provable cleanup. Three tiers: `make test-e2e` (smoke matrix), the PR-gating `make test-e2e-regression` (routing/rewrite-across-Retry, health failover, upstream TLS parity, HTTP/3 with UDP release, streaming/upgrade, startup retry, graceful drain, two-node state isolation, real Docker discovery, hermetic Pebble ACME HTTP-01, observability correlation, trusted-proxy identity), and `make test-e2e-soak` (scheduled stress). A depguard rule makes the black-box boundary mechanical: no `httptest`, no Statute internals, and only the binary under test may import the `statute` package. See `docs/e2e.md`.
- `AutoTLS(...).Directory(url)` overrides the ACME directory URL for one source: Let's Encrypt staging during rate-limit-sensitive rollouts, or a private ACME CA (step-ca, Pebble). Empty stays Let's Encrypt production, and the resolved/exported schema always carries the final `Directory` value. The override reaches both issuance paths — the shared autocert manager and the in-tree pinned HTTP-01/DNS-01 managers. `Resolve` rejects a directory that is not an absolute HTTPS URL — plain HTTP fails closed, because ACME account and order material must never travel unencrypted — and, mirroring the email rule, rejects sources that share one ACME account while naming different directories. New lint warnings: `TLS005` (Let's Encrypt staging), `TLS006` (any other non-Let's-Encrypt directory).
- `JSONLog(...).Statuses("400-499", "500-599")` restricts the access log to requests whose final status falls in the given inclusive ranges (a single status like `"404"` also works), independently of sampling. The filter is a hard gate ahead of every other logging rule, including "errors are always logged": `Statuses("200-299")` really does suppress 500s, while errors within the selected ranges are never sampled out and in-range statuses below 400 keep the configured `Sample` rate. Filtering applies to the final status — the recorder already ignores 1xx interim responses, so a 103 → 404 exchange filters as 404. `Resolve` rejects malformed or out-of-range (`[100, 599]`) inputs and normalizes the rest into canonical form — sorted ascending with overlapping and adjacent ranges merged — which the exported schema carries as `Statuses` on the resolved access log.
- `statute.Health(addr, path)` configures a dedicated process health endpoint on its own listener that brackets application availability: `Start` binds and serves it first — before certificate managers, the initial Docker sync, and every other socket — and `Shutdown` closes it last, after the content and metrics listeners drain. Liveness at the configured path (default `/healthz`) answers `200 "ok"` for the whole time the process runs; readiness at the path plus `/ready` answers `503 "not ready"` throughout startup, `200 "ok"` once startup commits (listeners bound, certificate managers started, initial Docker sync complete), and `503 "not ready"` again for the entire shutdown grace period — probes get answers, not refused connections, until the drain completes. Readiness does not wait for asynchronous HTTP-01 certificate warm-up. Matching is exact: only the two health paths answer, everything else — trailing-slash and subtree requests included — returns 404, and no metrics or pprof are mounted. The path must start with `/`, must not be `/`, and must not end with `/`; `Resolve` rejects other shapes. A failed `Start` fully stops the health server (socket released, serve goroutine awaited) and a retried `Start` constructs a fresh one and serves health again. The `statutelifecycle` SLC100 analyzer now models this rollback-owned early publication: a publish rooted at a start attempt whose deferred rollback provably stops and awaits the server is attempt-bracketed, not a leak.
- `Transport.FlushInterval` exposes the reverse proxy's response flush interval as pool policy, e.g. `"100ms"`: every route proxying to the pool shares the one interval, and active health probes are unaffected (they ride the pool transport, not the proxy). The default `0` keeps Go's `ReverseProxy` default — no periodic flushing — and detected streaming responses (unknown Content-Length, `text/event-stream`) keep flushing immediately regardless. Non-negative durations only, parsed like the other transport durations; there is no Traefik `-1` immediate-flush sentinel, and no Docker label form.
- Upstream health policy extensions: `HealthCheck.Host` overrides the `Host` header active probes carry — one precedence rule: the override when set, else the derivation from `UpstreamHost` exactly as before, with proxied requests following `UpstreamHost` either way — and is validated like `HostValue`. `HealthCheck.Statuses` lists the exact probe statuses accepted as healthy (each within 100–599); empty keeps the 200–399 default. Setting either field stops probes from following redirects, so the health endpoint's own status is judged; default probes keep following redirects. Setting either without a probe `Path` is a resolve error rather than a silent policy drop.
- Passive health checks: `Pool.PassiveHealthCheck{FailureWindow, MaxFailures}` demotes a backend out of selection once it accumulates `MaxFailures` failed attempts — a transport error or a 5xx response — inside the sliding window. A request canceled by its own client is not a failure (a client abort is not a backend fault); a deadline that expires waiting on the backend is. Failures are windowed, not consecutive: successes neither clear nor extend the window, and recovery happens only as failures age out, computed lazily with no background goroutine. Counting is per backend attempt, so under `Retry` each attempt counts against the backend that served it even when the request succeeds on another backend. Passive health is independent of active probing — it works with active checks disabled, and an active probe success never clears a passive window — and the lint rule `HC001` no longer fires for a passive-only pool. Degraded mode is unchanged: a pool whose every backend is demoted, including a single-backend pool, keeps serving. Both fields must be set together; window state is generation-owned — reset on restart, with a stopped generation's late recordings inert. The new fields have no Docker label form; they exist only in compiled configuration.
- In-process handler routes: `Match(...).Handle(h)` mounts any `http.Handler` from the same binary as a route action — the fourth mutually exclusive action beside `ProxyTo`, `Serve`, and `RedirectTo`, for health endpoints, debug pages, and small APIs living beside the proxy. The handler composes with route middleware, participates in declaration-order matching like every static route, and drains through graceful shutdown like proxied requests. It receives the request path unstripped — the wildcard prefix stripping is `Serve`-specific — while the hoisted header operations and path rewrites apply as usual: matching observes the original path, the handler the rewritten one. Under a `Retry` the handler may be re-entered once per attempt (idempotent methods only, as `Retry` enforces), and it is invoked concurrently, so it must be safe for concurrent use. Resolve rejects `Handle(nil)` — the call declares the action, so a nil handler is its own error rather than an action-less route. The resolved schema carries the handler as an opaque `Handler` reference excluded from serialization plus a `HandlerRoute` boolean that stands in for it in the JSON export; the DOT graph renders a handler route as an edge-less route node, and Docker labels cannot reference or construct handlers — they exist solely in compiled configuration.
- Docker label middleware mapping: `Docker().Middleware(name, mw...)` registers a named, code-owned middleware chain that container labels may reference, and `Docker().DefaultMiddleware(mw...)` declares a chain applied to every Docker-discovered route, outermost. A `traefik.http.routers.<r>.middlewares` label — previously warned about and ignored — now resolves its comma-separated names against the registry, matching the registered name verbatim (`@provider` suffix included), so containers already labeled for Traefik migrate without edits while labels stay unable to define middleware of their own. References are router-scoped, as in Traefik: routers sharing one service keep their own chains on their own routes while pooling into the same backends. Per route the chain runs defaults first, then the router's referenced chains in label order, then the `statute.timeout` / `statute.ratelimit` / `statute.compress` hints. A router referencing an unregistered name fails closed — its routes are omitted from the generation with a warning naming the missing middleware, so a route that asked for an auth policy is never served without it, while sibling routers and services keep routing. Both chains resolve at startup through the standard middleware resolver, and the resolved schema carries them as `Docker.Middleware` and `Docker.DefaultMiddleware`.
- Path rewrite middleware: four primitives transform the request path before it is proxied or served. `StripPrefix(prefix)` removes a prefix, `AddPrefix(prefix)` prepends one, `ReplacePath(path)` substitutes a fixed path, and `RewritePath(pattern, replacement)` rewrites through an RE2 regexp with `$1`-style capture references, following `regexp.ReplaceAllString`. Stripping the whole path leaves `/`, a path the prefix does not cover passes through untouched rather than 404ing, and a regexp result that loses its leading slash or empties the path is normalised back to a rooted one. The query string is carried through untouched except by `ReplacePath`'s explicit `?query` suffix, which replaces it — a trailing `?` clears it, no `?` at all preserves it. Like the header operations, the rewrites are hoisted out of the middleware chain and applied at the route's edge, before every other middleware and in declaration order among themselves, so where a rewrite sits in the `With(...)` list does not change the result: the cache key, the remaining middleware, and the upstream all see the same rewritten path, and a `Retry` beneath never observes a half-rewritten one. Each rewrite works on a clone of the request rather than mutating it, which keeps it exactly-once when a retry re-serves the same request. Route matching and the access log observe the original path. A `StripPrefix`/`AddPrefix` prefix is a decoded literal, while `ReplacePath` takes an escaped target, so it is the primitive for a path that must carry an escaped `%2F`; `RewritePath` matches the decoded path, so a client's escaped `%2F` becomes a real separator to the pattern. `StripPrefix` matches on the decoded path — the form the router matched — so a request routed under the prefix always has it stripped, even through an escaped boundary slash (`/api%2Ffoo`) or a percent-encoded prefix (`/a%70i`); the boundary slash becomes the new root and every later `%2F` stays escaped, so `/api/foo%2Fbar` and `/api%2Ffoo%2Fbar` both reach the upstream as `/foo%2Fbar`, never the decoded `/foo/bar`. Prefixes are normalised at resolve time — every trailing slash trimmed, so `StripPrefix("/api/")` and `StripPrefix("/api")` are one declaration and the resolved export publishes `/api` — and resolve rejects what could not work: an empty, slash-only, `?`/`#`/`%`-carrying, or doubled-leading-slash (`//`, `/\`) prefix, a `ReplacePath` target that is not rooted, is protocol-relative, carries a `#`, holds an invalid `%`-escape, or whose explicit query carries a space or control byte, and a `RewritePath` pattern that is empty or does not compile. The resolved schema gains `PathPrefix`, `PathPattern`, `PathReplacement`, `PathQuery`, and `PathQuerySet` carrying the normalised transform for the JSON export.
- DNS-01 propagation controls: `AutoTLS(...).CloudflareDNS01(token)` takes a `Propagation(statute.DNSPropagation{...})` policy replacing the fixed 15-second wait between publishing the challenge TXT record and asking the CA to validate it. A `Delay` alone is that wait with a duration you choose; a list of `Resolvers` (`host:port`) turns it into a check — after the delay, statute polls every listed resolver and requests validation only once all of them serve the expected TXT value, on a `Timeout` (default `"2m"`) and `Interval` (default `"5s"`) window whose first round runs immediately and which never re-queries a resolver that has already answered. Lookup errors leave a resolver unsatisfied rather than failing, since an unpropagated record is indistinguishable from `NXDOMAIN`; the deadline does fail, naming the record and the laggards, without spending one of the five validation failures Let's Encrypt allows per hostname per hour. The delay plus timeout is added to the five-minute per-order cap so a long policy is not cancelled mid-wait. Resolve rejects the shapes that would do nothing or could not work: a policy that waits for nothing (a zero delay with no resolvers), `Timeout` or `Interval` without `Resolvers`, a delay or timeout above 10 minutes, a non-positive timeout, an explicit interval below 100ms or above the timeout (the 5s default clamps down to a shorter timeout), a resolver that is not `host:port` with a port in 1–65535, and a resolver repeated in any spelling — addresses are canonicalised (IP literals in canonical text form, hostnames lowercased, decimal ports) into the resolved schema — plus `Propagation` on a source without `CloudflareDNS01`. Rounds probe all pending resolvers concurrently, each probe bounded by one interval, so an unreachable resolver spends its own budget, not everyone's. The resolved schema gains `CloudflareDNS01.Propagation` carrying the normalised policy for the JSON export.
- Configurable downstream TLS protocol policy: `statute.TLSPolicy` is a listener option carrying `MinVersion`, `MaxVersion` (`statute.TLS12` or `statute.TLS13`; there are deliberately no TLS 1.0/1.1 constants and resolve rejects any other value, so the floor cannot be lowered) and `CipherSuites`, a list of ten ECDHE `statute.TLSECDHE*` constants. Suites govern TLS 1.2 handshakes only — crypto/tls accepts no TLS 1.3 suite override — so pinning them under `MinVersion: TLS13` is a resolve error rather than a dead setting. So are an unsupported version, an inverted version window, an unknown or repeated suite, a second policy on one listener, a policy on a redirect-only listener, `HTTP3()` under a 1.2 cap (QUIC is defined over TLS 1.3), a suite list omitting both AES-128-GCM suites (net/http refuses to serve TLS with such an override whether or not HTTP/2 is enabled, so the listener would bind and never answer a handshake), and an RSA-only suite list under a 1.2 cap on a listener with a pinned HTTP-01/DNS-01 source — the in-tree manager's keys are always ECDSA P-256 and the SNI router never falls back past a matching source, so no static fallback rescues those domains. The same policy over automatic sources is lint rule `TLS004`, a warning rather than an error: autocert picks each leaf's key type from the ClientHello, so only clients without ECDSA support get servable RSA certificates, and an advertised TLS-ALPN-01 challenge certificate (ECDSA P-256) fails validation. The policy is applied where every listener's `tls.Config` is built, so the TCP and QUIC listeners share it, and the resolved schema gains `Listener.TLSPolicy` carrying the normalised form (`"1.2"`/`"1.3"` and IANA suite names in declaration order) for the JSON export.
- Lint rule `TLS003` (warning): a domain issued by more than one ACME certificate manager — two pinned sources with distinct storage roots or challenge kinds, or a pinned source and an automatic one — orders and renews that domain once per manager, spending Let's Encrypt's duplicate-certificate limit (5 per week) several times over. Two automatic sources are not reported: they feed the one shared autocert manager, whose domain set is the union.
- SNI-scoped TLS and ACME policies on one listener: `HTTPS(":443", ...)` accepts any number of TLS sources — `AutoTLS` (HTTP-01 or DNS-01), `StaticTLSFor(host, cert, key)` scoped to one SNI name or wildcard pattern, and hostless `StaticTLS` as the fallback — and a per-listener certificate router picks one per handshake by SNI: exact name first, then wildcard (covering exactly one extra label), then the fallback. `AutoTLS(...).HTTP01()` pins a source to the HTTP-01 challenge: it issues through the in-tree ACME manager (the same machinery as DNS-01) rather than autocert, whose hard-coded preference would attempt TLS-ALPN-01 first, so a pinned source never advertises `acme-tls/1` and never burns a failed validation. The default remains automatic (TLS-ALPN-01 where advertisable, HTTP-01 fallback). Combining it with `CloudflareDNS01` on one source, claiming one name from two sources, or declaring a second hostless fallback is a resolve error, and HTTP-01 sources reject wildcard domains outright. Every name — AutoTLS domains, static hosts, incoming SNI — is canonicalised identically (case, trailing dot, IDNA A-label) before routing and duplicate detection. HTTP/3 shares the router, static key pairs load at server construction, and the resolved schema gains `Listener.AutoTLSSources`/ `StaticTLSSources` (declaration order; the singular fields mirror the first source of each kind), `StaticTLS.Host`, and the per-source `AutoTLS.Challenge` policy (`ChallengeAuto`/`ChallengeHTTP01`/ `ChallengeDNS01`). Name canonicalisation is a fixed point, so no spelling of a name (any number of trailing dots or surrounding spaces) can pass duplicate detection as distinct and then collide in the router; ACME domains are additionally held to the strict IDNA lookup form, since a name autocert's host policy would drop can never be issued, while static hosts keep the lenient fallback. `"*"`, `"*."`, and a `*` outside a single leading `"*."` label are resolve errors rather than a catch-all no handshake can select. Three checks span the whole config: an `HTTP01()` source with no plain HTTP listener anywhere (nothing would serve the challenge tokens), two pinned sources persisting one domain to the same `<storage>/<challenge>/` path (two managers racing to rename over one stored key pair — the same domain on two automatic listeners stays legal, unioned into the shared autocert manager), and pinned sources sharing an ACME account directory but disagreeing on `Email` (the second registration returns `ErrAccountAlreadyExists` and its contact is silently dropped).
- The in-tree ACME manager (DNS-01 and pinned HTTP-01) gained the robustness autocert has: a usable certificate keeps serving handshakes while its replacement is issued (renewal is a separate predicate from validity), orders are deduplicated per host with a one-minute cooldown after a failure and run on the manager's own context rather than a handshake's, certificates persist through a temp file and rename (key first) so a crash cannot leave a chain without its key, authorizations are polled at the authorization URL — the only place terminal states appear — pending authorizations are deactivated after a failed order to spare rate-limit quota, the CSR is SAN-only (RFC 8555 §7.4), and start/warm-up/stop have a defined lifecycle that `Shutdown` drives before the listeners close.
- Client-IP route matching: `Match(...).ClientIPs("10.0.0.0/8", ...)` makes client CIDRs part of route selection. A request from outside the ranges falls through to the next route — where `AllowIPs` middleware would answer 403 and stop — enabling trusted-network routes with authenticated fallbacks. The matcher uses the same verified client-IP resolution as rate limiting, so the listener's `TrustedProxy` policy governs it, and the canonical CIDRs appear on the resolved route as `ClientIPCIDRs`.
- Verified trusted proxies alongside direct traffic: the `TrustedProxy("cidr", ...).ClientIPHeader("...")` listener option resolves the client IP from a forwarded header only when the connection's direct peer falls inside an explicitly trusted CIDR range; every other peer is its own client and its forwarded headers are ignored. Of a multi-valued header the last value counts. The policy governs the access log, rate limiting, `AllowIPs`/`DenyIPs`, and `IPHash`, and takes precedence over `BehindCloudflare()`'s listener-wide trust.
- A per-pool upstream `Host` header policy: `UpstreamHost` on `Pool` chooses between forwarding the client's `Host` (the default, today's behavior), sending each backend its own host (`TargetHost`), or sending a fixed name (`HostValue("...")`). The policy appears in the resolved schema as `UpstreamHost`/`HostValue`, an explicit value is validated at resolve time, and health-check probes carry an explicit value too, so hostname-sensitive backends see consistent traffic.
- Per-upstream TLS verification settings on `Transport`: `ServerName` overrides the hostname verified (and sent as SNI) against the backend certificate, `RootCAFiles` replaces the system roots with internal-CA PEM files, and `InsecureSkipVerify` is an explicit escape hatch that the new lint rule `TLS002` warns about. Reverse-proxy requests and active health-check probes share the pool's transport, so both sides always apply the same policy. CA files load at server construction, keeping `Resolve` pure.
- First-class redirect route actions: `Match(...).RedirectTo(target, status)` answers matching requests with an HTTP redirect instead of proxying or serving files, and appears in the resolved schema as an explicit `Redirect` action (`Target`, `Status`). Statuses 301, 302, 303, 307, and 308 are allowed; the target may be fixed or preserve parts of the request through the `{request_uri}`, `{path}`, `{query}`, and `{host}` placeholders. Targets are validated at resolve time — unknown placeholders, non-redirect statuses, and header-breaking bytes are startup errors — and substituted request data is never rescanned for placeholders.
- A `statutehttp` `go/analysis` linter, integrated into the repository's custom golangci-lint build, rejects attempts to mutate Go request special fields (`Host`, `Content-Length`, `Transfer-Encoding`, and `Trailer`) through `http.Request.Header` or Statute's generic request-header middleware.
- Request and response header middleware: `SetRequestHeader`, `AddRequestHeader`, `RemoveRequestHeader`, `SetResponseHeader`, `AddResponseHeader`, and `RemoveResponseHeader`. Operations run in declaration order and appear in the resolved and exported schema as `HeaderName` / `HeaderValue`. Names are canonicalised and values validated at resolve time, rejecting header injection and the request names Go carries outside the header map (`Host`, `Content-Length`, `Transfer-Encoding`, `Trailer`). Operations apply once per request at the route's edges, so a `Retry` cannot repeat them per attempt; response mutations are applied when the final response header is committed — not on a 1xx preview — through a wrapper that preserves flushing and connection hijacking. On a proxy route, an explicit `X-Forwarded-For`, `-Host`, or `-Proto` declaration is reapplied after the proxy derives its own, so the route's value wins without making the fields it leaves alone spoofable.
- Hijacked protocol upgrades are observable as 101. The status recorder implements `Hijack`, delegating through `http.ResponseController` so a writer whose connection cannot be hijacked fails exactly as before; a successful hijack before any committed response latches 101 Switching Protocols and commits the recorder, while a failed attempt latches nothing and a response committed before the hijack keeps its status. The access log records `status: 101` for proxied WebSocket upgrades, `statute_requests_by_status_total` counts them under `101`, and `Statuses("101")` matches them alongside handler-written 101s. The recorded duration is unchanged and spans the tunneled connection lifetime, because the proxy handler returns when the tunnel closes.

### Changed

- The `statutelifecycle` SLC103 analyzer now requires exact WaitGroup provenance instead of reducing a start to one launch count and a cleanup to a `Wait`-anywhere boolean. A `WaitGroup` launch owes a `Wait` on the exact same group, normalized to lifecycle owner root plus the complete field-selection path — `r.a.wg` and `r.b.wg` are different groups even when they end in the same declared field type, a wait on another owner's group or another object's identically declared field proves nothing, and a `Wait` can no longer discharge raw `go` work or vice versa. Normalization is storage identity, not a lexical path: it resolves only through variables the body never reassigns — a root assigned twice may denote two different objects, so launches through it are unresolvable — only through pointer-typed aliases (`run := r`, `wg := &r.wg`), because a value copy like `wg := r.wg` names a different `WaitGroup` than the owner's, and a write or address escape anywhere along a field path (`r.child = ...` after launching on `r.child.wg`, or a pointer alias to the field passed onward as a value) invalidates every path below that prefix, since the storage the path names may have been replaced. Launches through a group no lifecycle owner root reaches, or whose provenance cannot be resolved, fail closed as undischargeable and are diagnosed. Matching `Wait` evidence inside typed `sync.Once.Do` callbacks still counts. The conventional `Add(1)` + `go` + `defer Done()` shape spends explicit registration capacity: only a plain `Add` statement with a constant positive count whose block position dominates the launch, with no loop between them, registers capacity — an `Add` inside a conditional branch or a `defer` is not provably executed before the goroutine starts, a launch the runtime repeats inside a loop spends capacity that was counted once, and a `goto` anywhere in the body disables registration entirely, because block ordering is dominance only for structured control flow — each unit is spent by at most one launched literal whose first statement is its only `Done`, deferred, with no `goto` in the literal: a defer under a conditional may run zero times, one inside a loop or behind a `goto` may register repeatedly, one preceded by other statements may be skipped by an early return, and a second `Done` would drive the counter past its registration. A counter operation the model cannot account for (a `Done` in the start body, a non-constant or negative `Add`, any counter operation inside a function literal other than the single recognized `Done` of an accepted launched literal — a rejected literal's `Done` poisons too, because its raw goroutine consumes registration an accepted launch might otherwise claim) poisons that group's capacity entirely, and so does an accepted-shape launch that finds no registration capacity to spend: it stays raw, and its unattributed `Done` must never leave a registration claimable by a later launch. Anything beyond that — a second goroutine on one `Add(1)`, `Add(0)`, an `Add` after the `go` — stays a raw obligation. Raw `go` statements remain deliberately count-based: each owes one completion signal discharged by visible channel receives in the cleanup by count; channel identity is out of SLC103's scope per the issue's non-goals, so that half is conservative join evidence, not per-channel provenance. Statute's own tree audits clean before and after.

### Security

- `clientIP` no longer trusts `X-Forwarded-For` without explicit trust configuration. The unconditional fallback let any client pick its own identity for everything keyed on the client address — rate-limit buckets, `AllowIPs`/`DenyIPs`, `IPHash` affinity, the access log's `remote` field, and the new client-IP route matching, where a forged header could select a trusted-network route past an authenticated fallback. Forwarded headers now count only under a listener's `TrustedProxy` policy or `BehindCloudflare`; otherwise the connecting peer is the client.

### Fixed

- The access log's `request_id` field now appears in real deployments. The RequestID middleware stored the identifier only in a derived downstream request context, while the runtime composes the access log at the listener level outside the route middleware chain, so the logger could never see it; the existing unit test had wired the two in the opposite, unrealistic order. The logger now installs a holder ahead of routing that the middleware fills, and a new test pins the runtime's actual composition. Found by the new black-box e2e observability scenario.
- Pinned ACME issuance now completes against CAs that answer the finalize request without a `Location` header while the order is still processing — RFC 8555 does not require one, and Pebble omits it, which made the client's internal completion poll fail on an empty order URL. The manager now settles such orders through the URI it already holds from order creation and fetches the issued chain; a genuine CA rejection still surfaces as before.
- The access-log/metrics status recorder now reports the status actually committed to the client in two edge cases where it previously drifted. A `Flush` before any `WriteHeader` commits an implicit 200, so a later `WriteHeader(500)` no longer records 500 for a response the client saw as 200. And 101 Switching Protocols — the one 1xx net/http records as final because no further response may follow it — now latches as the final status instead of falling through to the default 200. Both cases matter doubly with the new status filters, which key on exactly this recorded status.
- The status recorder now exposes `Unwrap`, so `http.ResponseController` can reach the underlying writer's `Hijacker`. `metricsMiddleware` wraps every listener with this recorder and the reverse proxy's protocol-upgrade path hijacks through the controller, which can only reach the connection through `Hijacker` or `Unwrap` — so no WebSocket upgrade could pass through an observability-wrapped listener at all. The hijacked handshake is written directly to the taken-over connection, bypassing the recorder, which at first recorded a proxied upgrade as the implicit 200; the recorder now implements `Hijack` itself (see below), so upgrades latch 101.
- `Start` is transactional, two-phase, and retryable. Phase one starts the non-listener prerequisites — pool health checkers, ACME managers with their DNS-01 warm-up, the Docker provider's initial sync — and binds every socket the configuration calls for (TCP listeners, HTTP/3 UDP conns, the metrics listener) without serving anything; a failure anywhere rolls all of it back and returns the error, joined with any rollback close failure. Only once every fallible step has succeeded does phase two launch the serve loops, start the HTTP-01 warm-up, and commit — so no request can be accepted, routed, or proxied by a `Start` that then fails, and there is no synchronous failure path left once application traffic is reachable. Previously listeners began serving as they bound: a later bind failure left earlier listeners answering requests — connections that a socket-only rollback cannot un-accept — and startup previously rolled back only the Docker provider at all. The rollback closes bare sockets, never the `http.Server` / `http3.Server` objects built to serve them — a closed server is permanently unusable, which would let a retried Start report success over dead listeners. Health checkers now start in `Start` rather than at construction: a server that never starts launches no probe goroutine, so there is nothing to stop, and a restarted checker begins with fresh failure counters, so repeated failed Starts cannot demote backends before the first real probe. The Docker provider's stop now waits for its event watcher as well as its reconcile loop, so a retry cannot overlap generations. HTTP/3 UDP sockets bind inside `Start` so a bind failure fails startup instead of being silently discarded; because quic-go never closes a caller-provided conn, `Shutdown` closes that socket after the HTTP/3 drain — it previously stayed bound for the life of the process — and an HTTP/3 serve loop that dies unexpectedly now logs the error and closes its socket instead of leaving a dead server holding an advertised port. The Alt-Svc header is advertised only while that serve loop actually runs, so a dead HTTP/3 endpoint is no longer offered to clients for the full ma window after its loop exits. TCP and metrics serve-loop exits are logged too. An ACME order cancelled by the manager stopping — a rollback mid-warm-up — no longer settles into the issuance failure cache: an error that is itself the manager's cancellation is dropped before it becomes observable, while genuine CA failures keep their one-minute cooldown even when they land during a stop. This is also the foundation the upcoming process health endpoint builds on, so a health listener can never outlive a failed start.
- Redirect routes no longer emit a protocol-relative `Location`. A client-controlled `{path}` or `{request_uri}` of `//evil.com` — sent directly as a `//evil.com` request path, or produced by a `StripPrefix` that exposes the leading segment of `/api//evil.com` — would otherwise become a `Location: //evil.com` that browsers follow off-site (an open redirect). A `Location` that comes out with a doubled leading slash (`//` or `/\`) is now collapsed to a single leading slash, keeping the redirect same-origin. The core case predates the path-rewrite work; it was surfaced by CodeQL on this change.
- HTTP/3 requests pass through the listener middleware chain — trusted-proxy policy, Cloudflare tagging, access log, metrics, tracing — exactly as HTTP/1.1 and HTTP/2 do. The QUIC server previously received the raw router, so listener-scoped behavior silently did not apply to HTTP/3 traffic.
- The access log and metrics record the final response status when an upstream sends a 1xx preview. The status recorder used to latch on the informational code, swallowing the final `WriteHeader` — behind those middlewares, net/http then committed an implicit 200 whatever the handler actually answered, and an Early Hints 404 reached the client as a success.
- Exact-path static routes serve the file their pattern names instead of the served directory's root. `Match("/robots.txt").Serve("./public")` now serves `./public/robots.txt`; prefix stripping is applied only to trailing-wildcard directory routes, whose behavior is unchanged.
- DNS-01 wildcard certificates are reused for matching SNI hosts instead of issuing and caching a separate certificate for each concrete hostname.

## [0.5.1] — 2026-08-22

### Changed

- Go 1.27 or newer is now required.
- CI now takes its Go version from `go.mod`, analyzes both Go and GitHub Actions with CodeQL, validates workflows with Actionlint, and discovers and runs every fuzz target independently.
- Commit signing is provided by a reusable local action and rejects a missing default branch instead of silently assuming `master`.

### Fixed

- Middleware resolution now distinguishes fallible and infallible middleware instead of manufacturing unused `nil` errors. This has no public API or behavior change.
- Formatting checks use the mutually compatible `gci`, `gofmt`, and `goimports` set under Go 1.27, without the deprecated `gofumpt` configuration.

## [0.5.0] — 2026-08-18

### Added

- Docker label discovery provider (`statute.Docker()`, new `Config.Docker` field): containers register routes and upstream pools via `statute.*` labels, discovered over the Docker Engine API (unix socket or TCP) with event-driven reconciliation, debounced bursts, atomic route-table generations, and pool-handler reuse that preserves health-check state across reconciles. Label-derived routes are matched only after all static routes. Includes a `TraefikLabels()` compat mode honoring the common subset of Traefik's docker labels — router rules with `Host`/`Path`/`PathPrefix` (`&&`, `||`, parentheses), `loadbalancer.server.port`/`.scheme`, loadbalancer health checks, `traefik.enable`, and `traefik.docker.network` — so fleets already labeled for Traefik migrate without editing compose files. Implemented in-tree with a minimal Docker API client (`internal/docker`); no new module dependencies. See `docs/docker.md` and `examples/docker`.

### Fixed

- Docker-discovered services with unsupported backend schemes — including `h2c`, which statute does not proxy — are now skipped with a warning instead of being silently registered as plain HTTP. This applies to both `statute.scheme` and Traefik's `loadbalancer.server.scheme` label.

## [0.4.0] — 2026-05-17

### Changed

- Extracted the pure config-string parsers (`Duration`, `DurationOr`, `Rate`, `Size`) out of `resolve.go` into a new internal package `internal/parse`; `resolve.go` calls them via `parse.*` and no longer imports `strconv`/`math`. `sizeMultiplier` reworked to a prefix-index form, extending accepted byte-size units to t/p/e/z/y/r/q. No public API change.
- Extracted the Cloudflare DNS-01 API client out of `cloudflare_api.go` into a new internal package `internal/cloudflare` (`cloudflare.Client`, `New`, `FindZoneID`, `AddTXTRecord`, `DeleteRecord`); `dns01.go` rewired accordingly. No public API change.
- Vanity host (`statute.kjanat.dev`) now also publishes a `404.html` carrying the same `go-import`/`go-source` meta, so every subpackage resolves directly for `go get` instead of relying on prefix fallback; browsers get a path-aware redirect to the exact pkg.go.dev page.
- CI `lint`, `fuzz`, and `examples` jobs moved to the lighter `ubuntu-slim` runner. `test` stays on `ubuntu-latest` because `go test -race` needs a C toolchain (cgo) that slim does not ship.

### Fixed

- Added package doc comments to the `basic` and `http-only` examples; pkg.go.dev rendered "There is no documentation for this package" for them. Enforced going forward by `revive`'s `package-comments` rule.
- `Rate` (rate-limit parser) now rejects non-finite counts: `strconv.ParseFloat` accepts `"NaN"`/`"Inf"`, which slipped past the positivity check and produced non-finite rates.
- Cloudflare `FindZoneID` no longer swallows API/auth/network errors during the zone-label walk and misreport them as "no zone found"; the underlying error now propagates.
- OpenTelemetry traces reported a hardcoded `statute.version` of `0.1.0`. It is now derived from `debug.ReadBuildInfo()` — the pinned module version when imported, the VCS revision for a local statute checkout, else `unknown` — with no hand-maintained constant. A `(devel)` statute dependency no longer borrows the host app's VCS stamp. The module path is derived via `reflect.TypeFor`, so it tracks module renames automatically.

## [0.3.0] — 2026-05-17

### Added

- `FuzzParseSize` fuzz target; loosened the `parseDuration` / `parseRate` / `parseSize` fuzz invariants to cut false failures.

### Changed

#### Breaking

- Module path renamed to `statute.kjanat.dev`. Importers must update their import paths. `.editorconfig` removed.

#### Repository & CI

- Moved `CODEOWNERS`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, and `SECURITY.md` under `.github/`; `SECURITY.md` rewritten and `CODE_OF_CONDUCT.md` condensed; `CONTRIBUTING.md` reframed (dropped the clustering non-goal, allow L4 SNI / PROXY-protocol passthrough).
- Pages workflow heredoc fix; CI fuzz step fixed (`-fuzz` cannot target multiple packages in one invocation); formatter/linter config tidied.

#### Complexity refactor (no behaviour change)

- Brought every function to cyclomatic complexity ≤ 10 (Go Report Card `gocyclo > 15`, then the repo's stricter `min-complexity: 10`). Large functions split into focused helpers across `server.go` (`newServer`, `Start`, `Shutdown`, `buildHTTPServer`), `resolve.go` (`Resolve`, `resolveListener`, `resolveRoute`, `resolveMiddleware`, `parseSize`, `expandDayWeekUnits`), `cors.go` (`corsHandler`), `graph.go` (`graphResolved`), `dns01.go` (`issue`), `export.go` (`Main`), and `retry.go` (`retryHandler`).
- `resolveMiddleware`'s type switch replaced by a `resolvableMiddleware` interface with per-type `resolve()` methods; `applyMiddleware`'s value switch replaced by a `middlewareBuilders` dispatch map.
- `graphResolved` now uses an error-accumulating `dotWriter`, removing the repeated `if err != nil` ladder.

#### Modernization

- Adopted stdlib helpers via the `modernize` analyzer: `maps.Copy`, `slices.Backward`, `strings.CutSuffix`, `sync.WaitGroup.Go`, removed redundant Go 1.22+ loop-variable copies.

#### Tooling

- Expanded the `golangci-lint` set: added `modernize`, `gosec`, `noctx`, `contextcheck`, `fatcontext`, `errchkjson`, `exhaustive`, `predeclared`, `usestdlibvars`, `usetesting`, `copyloopvar`, `reassign`, `wastedassign`, `gocheckcompilerdirectives`. Set `exhaustive.default-signifies-exhaustive: true`; extended the documented `_test.go` relaxation to `noctx`/`errchkjson`/ `usestdlibvars` (httptest noise).
- Hardening surfaced by the new linters: clamp negative durations before the `uint64` Prometheus conversion (gosec G115); switch `net.Listen` to `net.ListenConfig.Listen(ctx)` (noctx); rename the `max`-shadowing identifiers to `maxAttempts` (predeclared). Verified-intentional findings (best-effort cleanup context, log sampling RNG, allowlist-gated cert paths, same-host HTTP→HTTPS redirect) are suppressed with rationale.
- CI uploads coverage to Codecov from the existing `cover.out` profile.

### Fixed

- `parseSize` no longer overflows `int64` on very large inputs.
- Retry middleware: the large-body single-shot pass-through built its fallback `io.MultiReader` from `r.Body` *after* closing it, so reads past the buffered prefix failed with `ErrBodyReadAfterClose`. The body is now closed only once the stream is drained or has errored.
- Latent `staticcheck` SA5011 (possible nil dereference) in `TestBuildAutocertManager_SingleListener`.
- `unparam` finding: `resolveCompressMW` no longer returns an always-nil error.

## [0.2.0] — 2026-05-17

### Added

#### Polish foundation

- GitHub Actions CI (`vet`, `golangci-lint`, `go test -race -coverprofile`, fuzz with 30s budget, examples build).
- GitHub Actions release workflow that fires on `v*` tags, extracts the matching `CHANGELOG.md` section, calls `gh release create --notes-file`, and warms `proxy.golang.org` for pkg.go.dev.
- Explicit `.golangci.yml` with an opinionated set: `errcheck`, `govet`, `ineffassign`, `staticcheck`, `unused`, `gocritic`, `revive`, `gofumpt`, `misspell`, `unparam`, `prealloc`, `bodyclose`, `nilerr`, `errorlint`, `unconvert`.
- Dependabot config for `gomod` (with grouped OTel + `x/crypto` updates) and `github-actions`.
- Repo files: `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `CODEOWNERS`, `FUNDING.yml`, `.editorconfig`, issue templates (bug + feature, plus a blank-issue-disabled redirect), PR template with new-middleware checklist.
- README badge row: build status, godoc, Go report card, license, latest release.

#### Quality push

- Coverage target raised from 24% to >60%: new tests for `server.go`, `cloudflare_api.go`, `autotls.go`, `observability.go`.
- Fuzz tests for `parseDuration`, `parseRate`, `parseSize`.
- Benchmark suite for router matching, response-buffer replay, gzip compression, and rate-limit contention.
- `t.Parallel()` across all CPU-bound tests.

#### Feature expansion

- `statute.CORS(...)` middleware with `Origins`, `Methods`, `Headers`, `Credentials`, `MaxAge`, `ExposeHeaders` builders. Spec-compliant preflight. Wildcard origin with `Credentials()` is rejected at resolve time.
- `statute.SecurityHeaders()` middleware with `HSTS`, `CSP`, `FrameOptions`, `ContentTypeOptions`, `ReferrerPolicy`, `PermissionsPolicy` builders. Sensible defaults; HSTS strictly opt-in.
- `statute.RequestID()` middleware with `Header()` and `From()` builders. Generates a 16-byte hex ID, propagates to upstream, surfaces in the JSON access log as a `request_id` field.
- `statute.BodyLimit("1MB")` middleware backed by `http.MaxBytesReader`. Adds a `parseSize` parser to the resolve stage.
- `statute.BasicAuth(realm, users)` middleware. Users map values must be bcrypt hashes; resolve-time validates the prefix and runtime uses `crypto/subtle.ConstantTimeCompare`.
- `statute.AllowIPs(...)` and `statute.DenyIPs(...)` middleware backed by `netip.Prefix`. Respects `BehindCloudflare()` because it uses the shared `clientIP` helper.

#### DX and wow moves

- `Makefile` with `test`, `test-race`, `lint`, `cover`, `bench`, `fuzz`, `build-examples`, and `all` targets.
- `examples/dev/docker-compose.yml` runnable demo: three echo backends behind a statute proxy.
- Godoc `Example*` functions for the major constructors; rendered inline on pkg.go.dev.
- `statute.Main` gains two new flags:
  - `-graph` emits a Graphviz `.dot` representation of the resolved topology.
  - `-lint` audits the resolved config against eight production-readiness rules (`RHT001` ReadHeaderTimeout, `HC001` health checks, `OBS001` metrics, `LB001` single-backend pool, `TLS001` storage on `/tmp`, `RL001` rate too low, `AUTH001` BasicAuth on HTTP, `SHUT001` short grace period).
- `docs/comparison.md` comparing statute with nginx, Caddy, and Traefik.

### Changed

- The `MiddlewareType` iota in `resolved/resolved.go` is now documented as an append-only public contract for the JSON export format.

### Internal

- New direct dependency: `golang.org/x/crypto/bcrypt` (already transitively present).

---

## [0.1.0] — 2026-05-07

### Added

- Initial release.
- HTTP/1.1 and HTTP/2 listeners (`HTTP`, `HTTPS`).
- HTTP/3 listener via [quic-go](https://github.com/quic-go/quic-go); `Alt-Svc` header advertised on the HTTPS response.
- TLS modes:
  - `StaticTLS(certFile, keyFile)`.
  - `AutoTLS(domains...)` via [autocert](https://pkg.go.dev/golang.org/x/crypto/acme/autocert) with HTTP-01 + TLS-ALPN-01.
  - `AutoTLS(...).CloudflareDNS01(token).Zone(id)` — custom DNS-01 manager (account key + cert persistence, hourly renewal) without lego or certmagic.
- `Listener.BehindCloudflare()` option: drops `acme-tls/1` ALPN entry and trusts `CF-Connecting-IP` / `True-Client-IP` for client-IP attribution.
- Upstream pools with weighted backends, backup tier, active health checks (consecutive thresholds), and four strategies: `RoundRobin`, `LeastConnections`, `IPHash`, smooth-weighted-RR (`Weighted`).
- Route declaration with `Match(pattern).Host(...).ProxyTo(name)` or `Serve(dir)`. Patterns: exact or trailing `/*`. Routes matched in declaration order.
- Middleware: `Timeout`, `RateLimit(...).Per(...)`, `Retry(max, OnStatus(...))`, `Cache`, `Compress(Gzip, Brotli)`, `ETag`. Retry skips non-idempotent methods, gRPC, SSE, WebSocket upgrades, and bodies > 1 MiB.
- Observability:
  - `JSONLog(dest).Sample(rate)` access log; errors logged unconditionally.
  - `Prometheus(addr, path)` text exposition endpoint, with pprof under `/debug/pprof/*` on the same listener.
  - `OTLP(endpoint).ServiceName(...).Insecure().Sample(rate)` distributed tracing via gRPC, with W3C trace-context propagation to upstream backends.
- `Defaults` block: `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout`, `MaxHeaderBytes`. `ReadHeaderTimeout` defaults to `5s` (Slowloris mitigation).
- `Shutdown` block: `GracePeriod`, `DrainListeners`. Signal handlers for SIGINT/SIGTERM with parallel listener drain and OTel span flush.
- Two-layer architecture: surface API (`statute.kjanat.dev`) and resolved schema (`statute.kjanat.dev/resolved`).
- `statute.Resolve(cfg)` and `statute.Export(cfg, w)` for tooling. `statute.Main(cfg)` CLI wrapper with `-validate` and `-export` flags.

[Unreleased]: https://github.com/kjanat/statute/compare/v0.14.1...HEAD
[0.14.1]: https://github.com/kjanat/statute/compare/v0.14.0...v0.14.1
[0.14.0]: https://github.com/kjanat/statute/compare/v0.13.3...v0.14.0
[0.13.3]: https://github.com/kjanat/statute/compare/v0.13.2...v0.13.3
[0.13.2]: https://github.com/kjanat/statute/compare/v0.13.1...v0.13.2
[0.13.1]: https://github.com/kjanat/statute/compare/v0.13.0...v0.13.1
[0.13.0]: https://github.com/kjanat/statute/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/kjanat/statute/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/kjanat/statute/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/kjanat/statute/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/kjanat/statute/compare/v0.8.3...v0.9.0
[0.8.3]: https://github.com/kjanat/statute/compare/v0.8.2...v0.8.3
[0.8.2]: https://github.com/kjanat/statute/compare/v0.8.1...v0.8.2
[0.8.1]: https://github.com/kjanat/statute/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/kjanat/statute/compare/v0.7.2...v0.8.0
[0.7.2]: https://github.com/kjanat/statute/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/kjanat/statute/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/kjanat/statute/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/kjanat/statute/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/kjanat/statute/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/kjanat/statute/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/kjanat/statute/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/kjanat/statute/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/kjanat/statute/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/kjanat/statute/releases/tag/v0.1.0
