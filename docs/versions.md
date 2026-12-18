# Versions

Checked on 2026-12-17 against the official sources listed below, not from memory or notes.
The build pins them in the root `pom.xml`; modules never declare versions.

| Piece | Version | Source |
|---|---|---|
| Java | 25 | |
| Spring Boot | 4.2.0 (2026-11-19) | Maven Central |
| Spring Framework | 7.1.0 | managed by Boot 4.2.0 |
| Spring Security | 7.2.0 | managed by Boot 4.2.0 |
| Spring Authorization Server | 7.2.0 | now released with Spring Security (`spring-security-oauth2-authorization-server`); Boot starter `spring-boot-starter-oauth2-authorization-server` |
| Spring AI | 2.1.0 (2026-11-19) | Maven Central, `spring-ai-bom` |
| MCP Java SDK | 2.2.0 | pinned by Spring AI 2.1.0 (`spring-ai-mcp`). 2.2.1 exists; we take what Spring AI pins |
| `mcp-security` (`org.springaicommunity`) | 0.1.15 | Maven Central; built on MCP SDK 2.2.0 and Spring Security 7.2.0; compatible with Spring AI 2.0.x and 2.1.x |
| Testcontainers | 2.0.5 | managed by Boot 4.2.0 |
| MCP specification | 2026-07-28 | the revision `mcp-security` targets |

Resolved tree confirmed with `./mvnw dependency:tree`.

## mcp-security 0.2.0

Announced but not released at the time of writing (`docs/migration.md` in the upstream repo). It requires
Spring AI 2.1.x and changes the client side the most:

- Tokens are only obtained for authenticated users (no more anonymous `authorization_code` tokens), stored by
  principal name.
- Client ID Metadata Documents (CIMD) on by default, tried before dynamic client registration.
- Hybrid flows removed; several client classes and properties renamed.

So `agent-client` stays thin and is built around a logged-in user from the start. Upgrade when 0.2.0 ships.

## Facts checked along the way

- **CVE-2026-59318** (Spring AI tool resolver fallback, unadvertised tool dispatch): affects Spring AI 2.0.0,
  1.1.0-1.1.8 and 1.0.0-1.0.9; fixed in 2.0.1 (source: spring.io/security/cve-2026-59318). Spring AI 2.1.0 has
  `spring.ai.tools.resolution.fallback.enabled`, default `false` (from the jar's configuration metadata); turning it
  on brings the old behaviour back. The "unadvertised tool" scenario is therefore a misconfiguration test.
- **WebMVC only:** `mcp-security`'s OAuth2 and API-key server support require WebMVC; WebFlux only gets origin
  validation (0.1.15 `mcp-server.md`).
- **Audience validation is off by default** in `mcp-server-security` (`validateAudienceClaim`, RFC 8707), and
  session binding (`sessionBinding`) is opt-in. To be confirmed by the attack scenarios.
- **Eager issuer resolution:** `mcp-server-security-spring-boot` fetches the issuer's discovery document *and*
  JWKS while the context starts, so the MCP server fails to start if the authorization server is not reachable.
  Plain Spring Boot defers both until the first token. Found while building the skeleton; matters for startup
  order in Docker and Testcontainers.
- **Contribution policy:** `mcp-security` only accepts pull requests for issues assigned to their author, and
  rejects issues or pull requests driven only by an AI agent.
