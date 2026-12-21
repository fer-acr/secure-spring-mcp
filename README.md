# secure-spring-mcp

Research on authorizing AI agents: MCP with Spring Authorization Server in production.

The MCP server is an OAuth 2.1 resource server (it validates tokens, it never issues them), the agent's MCP client
is an OAuth 2.1 client acting on behalf of a user, and clients discover the authorization server through
OAuth 2.0 Protected Resource Metadata (RFC 9728).

## Research questions

1. **Delegation:** how does an agent act for a user without collecting more permissions than it needs
   (token exchange, audiences, resource indicators)?
2. **Least privilege per tool:** how do scopes map to per-tool permissions, and what does that cost in latency and
   complexity?
3. **Auditing:** how to record what the agent did, with which token and on whose behalf, traceably?
4. **Common failures:** open dynamic client registration, long-lived tokens, confused deputy, unadvertised tool
   resolution.

## Modules

| Module | Port | Role |
|---|---|---|
| `auth-server` | 9000 | Spring Authorization Server with the MCP adaptations (`mcp-authorization-server`) |
| `mcp-server` | 8090 | MCP server (WebMVC, streamable HTTP) protected as an OAuth 2.1 resource server (`mcp-server-security`) |
| `agent-client` | 8080 | Spring AI agent whose MCP client is an OAuth 2.1 client (`mcp-client-security`) |
| `e2e-tests` | - | Happy path and attack scenarios across the three apps, with Testcontainers |

The apps can start in any order: the MCP server only contacts the authorization server when the first token
arrives.

Versions, and where each was checked: [docs/versions.md](docs/versions.md). Library issues found along the
way, for the author to report upstream: [docs/findings.md](docs/findings.md).

## Decisions

Choices that shape the attack scenarios later. Each one is deliberate and easy to flip.

### `auth-server`

- **Dynamic client registration is off.** `mcp-authorization-server` turns it on by default, and then
  `POST /oauth2/register` accepts anyone, with no initial access token (an anonymous registration gets `201`).
  The agent is a pre-registered client instead (`agent-client`), and "open DCR" is kept for its own attack
  scenario: `spring.ai.mcp.authorizationserver.dynamic-client-registration.enabled=true`.
- **No OpenID Connect discovery.** MCP clients only need RFC 8414 (`/.well-known/oauth-authorization-server`),
  and the MCP library skips the audience (`aud` = `resource`) on access tokens that carry the `openid` scope.
  `/.well-known/openid-configuration` answers `404`.
- **Short-lived tokens:** access tokens 5 minutes, authorization codes 1 minute, refresh tokens 8 hours and
  rotated on every use. PKCE (S256) is required and consent is required, so the user sees which scopes the agent
  asks for.
- **One scope per MCP tool** (`orders.read`, `orders.annotate`, `refunds.issue`, `customers.delete`), all of
  them allowed for the agent client. What a token actually gets is what the agent asks for and the user approves.
- **Throwaway infrastructure for now:** one in-memory user (`alice`/`password`, override with
  `DEMO_USER_NAME`/`DEMO_USER_PASSWORD`), an in-memory client store and an RSA key generated at every start
  (tokens do not survive a restart). The client secret defaults to a dev value; set `AGENT_CLIENT_SECRET`.

### `mcp-server`

The MCP server is the support desk of a small online shop: in-memory customers and orders, and four tools of
increasing risk, each guarded by its own scope.

| Tool | Scope | What it does |
|---|---|---|
| `get_order` | `orders.read` | Read an order (read-only) |
| `add_order_note` | `orders.annotate` | Add a note, signed with the token's subject (low-impact write) |
| `issue_refund` | `refunds.issue` | Refund part of an order (moves money) |
| `delete_customer` | `customers.delete` | Delete a customer and all their orders (irreversible) |

- **Scopes are checked on the HTTP request, per tool.** `ToolScopeAuthorizationFilter` reads each `tools/call`
  and refuses it with `403` and `WWW-Authenticate: Bearer error="insufficient_scope", scope="<tool's scope>"`,
  the MCP spec's signal for scope step-up. A check inside the tool (`@PreAuthorize`) would refuse too, but as a
  tool error inside a `200`, which clients cannot act on. `initialize`, `tools/list` and notifications only need a
  valid token, so every tool is listed to every caller.
- **Fail closed.** Each `@McpTool` must declare `@RequiredScope` or the app does not start. A call to a tool with
  no declared scope is refused, whatever the token holds. A body the filter cannot read unambiguously (not JSON,
  duplicate keys, a `tools/call` without a name) gets `400`, so the MCP layer never runs a call the filter did not
  check. Batches are refused if any call in them is not covered.
- **Audience validation is on now, against a configured audience** (`spring.security.oauth2.resourceserver.jwt.audiences`,
  default `http://localhost:8090/mcp`, override with `MCP_SERVER_RESOURCE`). The MCP spec requires servers to
  reject tokens not issued for them, and auth-server already puts the client's `resource` in `aud`. We do not use
  mcp-server-security's `validateAudienceClaim(true)`: it rebuilds the expected audience from the request's
  `Host` header, so a caller holding a token for another MCP server gets it accepted by sending that server's
  host name (`LibraryAudienceValidationTest`). The "wrong audience" scenario can turn validation off by emptying
  the `audiences` list. Risk for the next step: if the agent's client does not send `resource`, its tokens have no
  `aud` and every call gets `401`.
- **Lazy issuer resolution.** The JWT decoder is Spring Boot's (`SupplierJwtDecoder`), handed to the library, so
  discovery and JWKS are fetched on the first token instead of at startup.
- **No CSRF, no HTTP session.** Bearer tokens are the only credential. With CSRF on (as in the library's default
  chain) a token-less `POST /mcp` gets `403` instead of the `401` that starts discovery.
- **`resource_metadata` is quoted** in the `401` and points to `/.well-known/oauth-protected-resource/mcp`
  (RFC 9728 path-suffixed form, since the resource is `/mcp`).
- **`scopes_supported` lists all four scopes.** RFC 9728 recommends it, but the MCP spec's scope selection tells a
  client without a `scope` hint to request all of them, `customers.delete` included. This is left in on purpose
  for the "excess scope" scenario.
- **Tests do not need auth-server.** `StubIssuer` serves a discovery document and JWKS on a random port and signs
  real RS256 tokens, so signature, issuer, expiry and audience are validated for real; nothing is mocked.
  `ToolCallTest` calls the tools with the MCP Java SDK client over streamable HTTP.

## Build

Requires Java 25. Docker is needed for the end-to-end tests.

```bash
./mvnw clean verify
./mvnw spring-boot:run -pl auth-server
```

## Status

- [x] Skeleton: four modules, each app starts
- [x] `auth-server` answers `/.well-known/oauth-authorization-server`
- [x] `mcp-server`: 3-4 tools of different sensitivity; `401` with `WWW-Authenticate` pointing to
      `/.well-known/oauth-protected-resource`
- [ ] `agent-client` discovers the authorization server (RFC 9728), gets a token and calls a tool
- [ ] End-to-end happy path in `e2e-tests`
- [ ] Attack scenarios: wrong audience, excess scope, unadvertised tool, open dynamic client registration
