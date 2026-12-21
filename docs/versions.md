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
  session binding (`sessionBinding`) is opt-in. Neither has a Boot property: both need a custom filter chain.
  When on, the expected audience is rebuilt per request from the request URL (`ResourceIdentifier#getResource`),
  i.e. from the `Host` header; see [findings.md](findings.md). `mcp-server` validates a configured audience
  through Spring Boot's `spring.security.oauth2.resourceserver.jwt.audiences` instead.
- **Eager issuer resolution:** `mcp-server-security-spring-boot` fetches the issuer's discovery document *and*
  JWKS while the context starts, so the MCP server fails to start if the authorization server is not reachable.
  Plain Spring Boot defers both until the first token. Found while building the skeleton; matters for startup
  order in Docker and Testcontainers. Worked around in `mcp-server`: Boot 4.2's issuer-uri decoder is a
  `SupplierJwtDecoder` that validates issuer and `jwt.audiences` (Boot 4.2.0 `JwtDecoderConfiguration` sources),
  and `McpServerOAuth2Configurer#jwtDecoder` accepts it; the context then starts with the issuer unreachable
  (`McpServerApplicationTest`).
- **The library's Boot auto-configuration backs off** (`@ConditionalOnDefaultWebSecurity`) as soon as the app
  declares a `SecurityFilterChain`, and with it the registration of `McpServerSecurityProperties`
  (`spring.ai.mcp.server.security.allowed-origins` / `allowed-hosts`); `@EnableConfigurationProperties` it again to
  keep origin validation (0.1.15 sources).
- **A custom `protectedResourceMetadataCustomizer` replaces the default one** (which set `authorization_servers`
  and `resource_name`) instead of adding to it, so those have to be set again (`McpServerOAuth2Configurer`
  0.1.15 sources).
- **Spring Security 7.2's `BearerTokenAuthenticationEntryPoint` already adds `resource_metadata`** (quoted, but
  pointing at `/.well-known/oauth-protected-resource` without the resource path), and since 7.1 has
  `setResourceMetadataParameterResolver` to change the URL. The metadata filter answers
  `GET /.well-known/oauth-protected-resource/**` and derives `resource` from the path suffix and the request's
  host (7.2.0 sources).
- **Spring AI 2.1 MCP annotations** live in `org.springframework.ai.mcp.annotation` (`spring-ai-mcp-annotations`);
  `@McpTool(annotations = @McpAnnotations(...))` carries the MCP tool hints, and `destructiveHint` defaults to
  `true`. The scanner's `ServerMcpAnnotatedBeans#getBeansByAnnotation(McpTool.class)` returns the tool beans
  (2.1.0 sources).
- **Sync tools run on the request thread** in a servlet app: Spring AI 2.1 registers a customizer that sets
  `immediateExecution(true)` (`McpServerAutoConfiguration#servletMcpSyncServerCustomizer`), so
  `SecurityContextHolder` holds the bearer token's authentication inside a tool (`ToolCallTest`).
- **MCP Java SDK 2.2.0 client** turns a `401`/`403` into `McpHttpClientTransportAuthorizationException`
  (`HttpClientStreamableHttpTransport` sources).
- **Dynamic client registration is on by default** in `mcp-authorization-server-spring-boot`
  (`spring.ai.mcp.authorizationserver.dynamic-client-registration.enabled`, default `true`), and it is *open*:
  `McpOpenClientRegistryAuthorizationManager` permits every `POST /oauth2/register` and the metadata advertises
  `registration_endpoint`. With it on, an anonymous registration returned `201` in our test; with it off, the
  endpoint is gone from the metadata and the request is refused (0.1.15 sources, `AuthorizationServerMetadataTest`).
- **Audience on the authorization server side:** `ResourceIdentifierAudienceTokenCustomizer` sets `aud` to the
  `resource` parameter of the *token* request, only when the client sends one, and never for access tokens
  that include the `openid` scope. Nothing ties a client to a resource: upstream lists "every client supports
  ALL `resource` identifiers" as a known limitation (0.1.15 sources and README).
- **A request with no scope skips consent** (`McpNoScopeClientConsentNotRequired`), even for a client
  registered with `require-authorization-consent: true`, and the token then has no `scope` claim at all
  (`AuthorizationCodeFlowTest`). A resource server that authorizes on "authenticated" alone hands such a
  token everything.
- **OIDC discovery is not served** by the MCP authorization server configuration: `/.well-known/openid-configuration`
  answers `404` on purpose so `NimbusJwtDecoder.withIssuerLocation` falls through to RFC 8414 instead of following
  a login redirect (comment in `McpAuthorizationServerConfigurer#init`).
- **Spring Boot 4.2 client defaults** for `spring.security.oauth2.authorizationserver.client.*`:
  `require-proof-key: true`, access token 5 min, refresh token 60 min, `reuse-refresh-tokens: true`
  (Boot 4.2.0 `OAuth2AuthorizationServerProperties` sources). We set rotation explicitly.
- **Metadata is server-wide:** `grant_types_supported` lists `authorization_code`, `client_credentials`,
  `refresh_token` and `urn:ietf:params:oauth:grant-type:token-exchange` whatever the registered clients allow;
  `code_challenge_methods_supported` is `["S256"]` only (fetched from a running `auth-server`).
- **Test gotcha:** the authorization endpoint reads a GET's parameters from the query string, so MockMvc's
  `.param(...)` yields `400 invalid_request (response_type)`; build the URI instead. And redirect URIs with
  host `localhost` must match exactly (only IP loopbacks get the RFC 8252 any-port rule;
  `OAuth2AuthorizationCodeRequestAuthenticationValidator`, Spring Security 7.2.0).
- **Contribution policy:** `mcp-security` only accepts pull requests for issues assigned to their author, and
  rejects issues or pull requests driven only by an AI agent.
