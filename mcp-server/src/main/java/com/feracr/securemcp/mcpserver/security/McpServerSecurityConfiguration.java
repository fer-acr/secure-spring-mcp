package com.feracr.securemcp.mcpserver.security;

import org.springaicommunity.mcp.security.server.boot.McpServerSecurityProperties;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.security.oauth2.server.resource.autoconfigure.OAuth2ResourceServerProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.web.BearerTokenAuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.util.Assert;
import org.springframework.util.CollectionUtils;

import static org.springaicommunity.mcp.security.server.config.McpServerOAuth2Configurer.mcpServerOAuth2;

/**
 * Replaces mcp-server-security's default filter chain (which then backs off) to change these things:
 * <ul>
 *     <li>the JWT decoder is Spring Boot's: it resolves the issuer on the first token instead of at startup, and
 *     validates a fixed audience ({@code spring.security.oauth2.resourceserver.jwt.audiences});</li>
 *     <li>the protected resource metadata advertises the tools' scopes;</li>
 *     <li>every {@code tools/call} needs the tool's own scope ({@link ToolScopeAuthorizationFilter});</li>
 *     <li>the 401 challenge quotes {@code resource_metadata} (the library's entry point drops the quotes) and
 *     a token-less POST gets that 401 rather than a CSRF 403.</li>
 * </ul>
 * Origin (and optional Host) validation keeps the library's properties and defaults.
 */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(McpServerSecurityProperties.class)
public class McpServerSecurityConfiguration {

    static final String RESOURCE_NAME = "Support desk MCP server";

    @Bean
    SecurityFilterChain mcpServerSecurityFilterChain(
            final HttpSecurity http,
            final OAuth2ResourceServerProperties resourceServerProperties,
            final McpServerSecurityProperties mcpSecurityProperties,
            final JwtDecoder jwtDecoder,
            final ToolScopeRegistry toolScopes,
            @Value("${spring.ai.mcp.server.streamable-http.mcp-endpoint:/mcp}") final String mcpEndpoint) {
        final String issuer = resourceServerProperties.getJwt().getIssuerUri();
        Assert.hasText(issuer, "spring.security.oauth2.resourceserver.jwt.issuer-uri must be set");
        final ProtectedResourceMetadataUrl metadataUrl = new ProtectedResourceMetadataUrl(mcpEndpoint);
        final BearerTokenAuthenticationEntryPoint entryPoint = new BearerTokenAuthenticationEntryPoint();
        entryPoint.setResourceMetadataParameterResolver(metadataUrl::resolve);
        return http
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                // Bearer tokens only, no cookie or session authentication, so there is nothing for CSRF to protect.
                // Left on (as in the library's default chain), CsrfFilter answers a token-less POST /mcp with 403,
                // and the client never gets the 401 + resource_metadata it needs to discover the auth server.
                .csrf(csrf -> csrf.disable())
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .with(mcpServerOAuth2(), mcp -> {
                    mcp.authorizationServer(issuer);
                    mcp.resourcePath(mcpEndpoint);
                    mcp.jwtDecoder(jwtDecoder);
                    // The library's own check derives the expected audience from each request's Host header;
                    // the decoder above checks a configured one instead. See README, Decisions > mcp-server.
                    mcp.validateAudienceClaim(false);
                    // A custom metadata customizer replaces the library's default one, so repeat what it set.
                    mcp.protectedResourceMetadataCustomizer(metadata -> metadata
                            .authorizationServer(issuer)
                            .resourceName(RESOURCE_NAME)
                            .scopes(scopes -> scopes.addAll(toolScopes.allScopes())));
                    mcp.allowedOrigins(mcpSecurityProperties.getAllowedOrigins());
                    if (!CollectionUtils.isEmpty(mcpSecurityProperties.getAllowedHosts())) {
                        mcp.allowedHosts(mcpSecurityProperties.getAllowedHosts());
                    }
                    // Runs after the library sets its own entry point, so this one wins.
                    mcp.oauth2ResourceServer(resourceServer -> resourceServer.authenticationEntryPoint(entryPoint));
                })
                .addFilterAfter(new ToolScopeAuthorizationFilter(toolScopes, mcpEndpoint, metadataUrl),
                        AuthorizationFilter.class)
                .build();
    }
}
