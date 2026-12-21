package com.feracr.securemcp.mcpserver;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springaicommunity.mcp.security.server.oauth2.jwt.AudienceValidationJwtDecoder;
import org.springaicommunity.mcp.security.server.oauth2.metadata.ResourceIdentifier;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidationException;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Why mcp-server does not use mcp-server-security's {@code validateAudienceClaim(true)}: its expected audience is
 * rebuilt from each request's URL, i.e. from the {@code Host} header, so whoever sends the request chooses it.
 * A token minted for another MCP server is accepted once the caller sends that server's host name. We validate a
 * configured audience instead ({@code spring.security.oauth2.resourceserver.jwt.audiences}).
 */
class LibraryAudienceValidationTest {

    private static final String OTHER_RESOURCE = "http://other-mcp.example/mcp";

    private final JwtDecoder tokenForAnotherServer = token -> Jwt.withTokenValue(token)
            .header("alg", "RS256")
            .subject("alice")
            .audience(List.of(OTHER_RESOURCE))
            .issuedAt(Instant.now())
            .expiresAt(Instant.now().plusSeconds(300))
            .build();

    private final JwtDecoder libraryDecoder =
            new AudienceValidationJwtDecoder(this.tokenForAnotherServer, new ResourceIdentifier("/mcp"));

    @AfterEach
    void clearRequest() {
        RequestContextHolder.resetRequestAttributes();
    }

    @Test
    void rejectsTheTokenWhenTheRequestCarriesOurHostName() {
        this.requestWithHost("localhost", 8090);

        assertThatThrownBy(() -> this.libraryDecoder.decode("token"))
                .isInstanceOf(JwtValidationException.class);
    }

    @Test
    void acceptsTheSameTokenWhenTheCallerSendsTheOtherServersHostName() {
        this.requestWithHost("other-mcp.example", 80);

        assertThat(this.libraryDecoder.decode("token").getAudience()).containsExactly(OTHER_RESOURCE);
    }

    private void requestWithHost(final String host, final int port) {
        final MockHttpServletRequest request = new MockHttpServletRequest("POST", "/mcp");
        request.setServerName(host);
        request.setServerPort(port);
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
    }
}
