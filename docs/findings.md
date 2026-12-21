# Findings for upstream

Issues and doc gaps found in the libraries while building this project. **None has been reported:** the
`mcp-security` project rejects AI-agent-driven issues and pull requests, so the author verifies and files them
personally. Each entry says what was observed, how, and what this project does about it.

Versions: `mcp-security` 0.1.15, Spring Security 7.2.0, Spring Boot 4.2.0 (see [versions.md](versions.md)).

## mcp-server-security

### 1. `resource_metadata` loses its quotes in the 401 challenge

- **Observed:** a token-less request gets
  `WWW-Authenticate: Bearer resource_metadata=http://localhost/.well-known/oauth-protected-resource/mcp`.
- **Cause:** `BearerResourceMetadataTokenAuthenticationEntryPoint` replaces Spring Security's
  `resource_metadata="..."` with `"resource_metadata=" + url`, without quotes. In RFC 7235 an auth-param value is a
  `token` or a `quoted-string`, and `:` and `/` are not token characters, so the header is malformed; RFC 9728
  section 5.1 shows the quoted form. Strict client parsers may not find the URL. Two smaller issues in the same
  method: the `".+"` regex is greedy (harmless today because Spring Security puts `resource_metadata` last), and
  the fallback branch appends the bare URL with no `resource_metadata=` name.
- **Upstream fix to suggest:** Spring Security 7.1+ has
  `BearerTokenAuthenticationEntryPoint#setResourceMetadataParameterResolver`, which makes the hotfix unnecessary
  (the class comment already says it should go once spring-security#18542 ships).
- **Here:** `mcp-server` sets that resolver on Spring Security's own entry point
  (`McpServerSecurityConfiguration`); `ProtectedResourceTest` asserts the exact quoted header.

### 2. The default filter chain answers a token-less POST with 403, not 401

- **Observed:** with the library's auto-configured chain, `POST /mcp` without a token (an MCP client's first
  `initialize`) returned `403` and no `resource_metadata`, so the client cannot start RFC 9728 discovery. In an
  otherwise identical chain, disabling CSRF turns it into the expected `401` (the session held a CSRF token,
  so `CsrfFilter` refused the POST before authentication). The upstream README only says the MCP Inspector "may
  need" CSRF turned off.
- **Upstream fix to suggest:** disable CSRF (or ignore it for the MCP endpoint) in
  `McpServerSecurityAutoConfiguration`, since the chain only authenticates bearer tokens.
- **Here:** CSRF off and sessions stateless in `McpServerSecurityConfiguration`.

### 3. `validateAudienceClaim(true)` trusts the Host header

- **Observed:** `AudienceValidationJwtDecoder` compares `aud` with `ResourceIdentifier#getResource()`, which is
  rebuilt from the current request URL. A token minted for `http://other-mcp.example/mcp` is rejected normally
  but accepted when the request carries `Host: other-mcp.example` (`LibraryAudienceValidationTest`). Behind a
  proxy, the expected audience also depends on forwarded-header handling. Only `allowedHosts`, off by default,
  stops this; the README presents audience validation as enforcing RFC 8707 with no caveat.
- **Upstream fix to suggest:** let the resource identifier be configured as an absolute URL and validate against
  that, or document that `allowedHosts` is required with `validateAudienceClaim`.
- **Here:** the library's check is off; Spring Boot validates the configured
  `spring.security.oauth2.resourceserver.jwt.audiences`.

### 4. Eager issuer resolution (doc gap)

Already in [versions.md](versions.md): the default decoder is built with `NimbusJwtDecoder.withIssuerLocation`
at startup, so the server will not start without the authorization server. Not a bug, but undocumented, and it
differs from plain Spring Boot. Passing Boot's lazy decoder through `jwtDecoder(...)` avoids it.

## mcp-authorization-server

### 5. Dynamic client registration is on and unauthenticated by default (doc gap)

The README says DCR is supported "by default" but not that the registration endpoint is open to anyone
(`McpOpenClientRegistryAuthorizationManager` permits every `POST /oauth2/register`; an anonymous registration got
`201` in `AuthorizationServerMetadataTest` with the property flipped). That is a deliberate MCP trade-off, but a
production deployment should know to turn it off or put a policy in front of it.

### 6. No-scope requests skip consent (doc gap)

`McpNoScopeClientConsentNotRequired` skips the consent screen when no scope is requested, even for clients
registered with `require-authorization-consent`, and the token carries no `scope` claim. It is safe only if
resource servers never authorize on authentication alone. Worth one sentence in the README.
