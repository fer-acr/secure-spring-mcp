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

The MCP server fetches the authorization server's metadata at startup, so start `auth-server` first.

Versions, and where each was checked: [docs/versions.md](docs/versions.md).

## Build

Requires Java 25. Docker is needed for the end-to-end tests.

```bash
./mvnw clean verify
./mvnw spring-boot:run -pl auth-server
```

## Status

- [x] Skeleton: four modules, each app starts
- [ ] `auth-server` answers `/.well-known/oauth-authorization-server`
- [ ] `mcp-server`: 3-4 tools of different sensitivity; `401` with `WWW-Authenticate` pointing to
      `/.well-known/oauth-protected-resource`
- [ ] `agent-client` discovers the authorization server (RFC 9728), gets a token and calls a tool
- [ ] End-to-end happy path in `e2e-tests`
- [ ] Attack scenarios: wrong audience, excess scope, unadvertised tool, open dynamic client registration
