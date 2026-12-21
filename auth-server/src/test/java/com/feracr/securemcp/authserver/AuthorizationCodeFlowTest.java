package com.feracr.securemcp.authserver;

import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.RequestBuilder;
import org.springframework.web.util.UriComponentsBuilder;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Walks the registered agent client through authorization code + PKCE, the way the MCP client will,
 * and checks what ends up in the access token: lifetime, scopes, subject and audience.
 */
@SpringBootTest
@AutoConfigureMockMvc
class AuthorizationCodeFlowTest {

    private static final String CLIENT_ID = "agent-client";
    private static final String CLIENT_SECRET = "agent-client-secret";
    private static final String REDIRECT_URI = "http://localhost:8080/authorize/oauth2/code/authserver";
    private static final String MCP_RESOURCE = "http://localhost:8090/mcp";
    private static final Pattern CONSENT_STATE = Pattern.compile("name=\"state\" value=\"([^\"]+)\"");

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JwtDecoder jwtDecoder;

    @Test
    void issuesAShortLivedTokenForTheConsentedScopesAndTheRequestedResource() throws Exception {
        final var verifier = codeVerifier();

        final var consentPage = this.mockMvc.perform(authorizationRequest("orders.read refunds.issue", verifier))
                .andExpect(status().isOk())
                .andReturn();
        final var consentState = consentState(consentPage);

        // The user approves only one of the two scopes the agent asked for.
        final var approved = this.mockMvc.perform(post("/oauth2/authorize")
                        .with(user("alice"))
                        .with(csrf())
                        .param("client_id", CLIENT_ID)
                        .param("state", consentState)
                        .param("scope", "orders.read"))
                .andExpect(status().is3xxRedirection())
                .andReturn();
        final var code = queryParam(approved, "code");

        final var jwt = exchange(code, verifier);

        assertThat(jwt.getSubject()).isEqualTo("alice");
        assertThat(jwt.getClaimAsStringList("scope")).containsExactly("orders.read");
        assertThat(jwt.getAudience()).containsExactly(MCP_RESOURCE);
        assertThat(jwt.getIssuer()).hasToString("http://localhost:9000");
        assertThat(Duration.between(jwt.getIssuedAt(), jwt.getExpiresAt())).isEqualTo(Duration.ofMinutes(5));
    }

    @Test
    void rejectsAnAuthorizationRequestWithoutPkce() throws Exception {
        final var rejected = this.mockMvc.perform(authorizationEndpoint(UriComponentsBuilder.fromPath("/oauth2/authorize")
                        .queryParam("response_type", "code")
                        .queryParam("client_id", CLIENT_ID)
                        .queryParam("redirect_uri", REDIRECT_URI)
                        .queryParam("scope", "orders.read")
                        .queryParam("state", "s1")))
                .andExpect(status().is3xxRedirection())
                .andReturn();

        assertThat(queryParam(rejected, "error")).isEqualTo("invalid_request");
        assertThat(queryParam(rejected, "code")).isNull();
    }

    @Test
    void rejectsAScopeTheClientIsNotRegisteredFor() throws Exception {
        final var rejected = this.mockMvc.perform(authorizationRequest("orders.read admin", codeVerifier()))
                .andExpect(status().is3xxRedirection())
                .andReturn();

        assertThat(queryParam(rejected, "error")).isEqualTo("invalid_scope");
    }

    @Test
    void skipsConsentAndGrantsNoScopeWhenNoScopeIsRequested() throws Exception {
        // mcp-authorization-server's consent rule: no requested scope, no consent screen, even for a client
        // with require-authorization-consent. The token then carries no scope at all, so the MCP server must
        // never authorize a tool on "authenticated" alone.
        final var verifier = codeVerifier();
        final var redirected = this.mockMvc.perform(authorizationRequest(null, verifier))
                .andExpect(status().is3xxRedirection())
                .andReturn();

        final var jwt = exchange(queryParam(redirected, "code"), verifier);

        assertThat(jwt.hasClaim("scope")).isFalse();
    }

    private RequestBuilder authorizationRequest(final String scope, final String verifier) {
        final var query = UriComponentsBuilder.fromPath("/oauth2/authorize")
                .queryParam("response_type", "code")
                .queryParam("client_id", CLIENT_ID)
                .queryParam("redirect_uri", REDIRECT_URI)
                .queryParam("state", "client-state")
                .queryParam("code_challenge", codeChallenge(verifier))
                .queryParam("code_challenge_method", "S256")
                .queryParam("resource", MCP_RESOURCE);
        if (scope != null) {
            query.queryParam("scope", scope);
        }
        return authorizationEndpoint(query);
    }

    /**
     * The authorization endpoint reads a GET's parameters from the query string, which MockMvc's
     * {@code param(...)} does not fill in, so the URI is built by hand.
     */
    private static RequestBuilder authorizationEndpoint(final UriComponentsBuilder query) {
        return get(query.encode().build().toUri()).with(user("alice"));
    }

    private Jwt exchange(final String code, final String verifier) throws Exception {
        final var tokenResponse = this.mockMvc.perform(post("/oauth2/token")
                        .with(httpBasic(CLIENT_ID, CLIENT_SECRET))
                        .param("grant_type", "authorization_code")
                        .param("code", code)
                        .param("redirect_uri", REDIRECT_URI)
                        .param("code_verifier", verifier)
                        .param("resource", MCP_RESOURCE))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString();
        final String accessToken = JsonPath.read(tokenResponse, "$.access_token");
        final Integer expiresIn = JsonPath.read(tokenResponse, "$.expires_in");
        assertThat(expiresIn).isBetween(290, 300);
        return this.jwtDecoder.decode(accessToken);
    }

    private static String consentState(final MvcResult consentPage) throws Exception {
        final var matcher = CONSENT_STATE.matcher(consentPage.getResponse().getContentAsString());
        assertThat(matcher.find()).as("consent page with a state field").isTrue();
        return matcher.group(1);
    }

    private static String queryParam(final MvcResult result, final String name) {
        final var location = result.getResponse().getRedirectedUrl();
        assertThat(location).startsWith(REDIRECT_URI);
        return UriComponentsBuilder.fromUriString(location).build().getQueryParams().getFirst(name);
    }

    private static String codeVerifier() {
        final var bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String codeChallenge(final String verifier) {
        try {
            final var digest = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (final NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
