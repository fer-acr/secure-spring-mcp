package com.feracr.securemcp.authserver;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasItems;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The RFC 8414 metadata document is what an MCP client reads after following the MCP server's
 * protected resource metadata (RFC 9728). These assertions pin what it advertises.
 */
@SpringBootTest
@AutoConfigureMockMvc
class AuthorizationServerMetadataTest {

    private static final String ISSUER = "http://localhost:9000";

    @Autowired
    private MockMvc mockMvc;

    @Test
    void servesTheAuthorizationServerMetadataWithTheConfiguredIssuer() throws Exception {
        this.mockMvc.perform(get("/.well-known/oauth-authorization-server"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.issuer").value(ISSUER))
                .andExpect(jsonPath("$.authorization_endpoint").value(ISSUER + "/oauth2/authorize"))
                .andExpect(jsonPath("$.token_endpoint").value(ISSUER + "/oauth2/token"))
                .andExpect(jsonPath("$.jwks_uri").value(ISSUER + "/oauth2/jwks"))
                .andExpect(jsonPath("$.revocation_endpoint").value(ISSUER + "/oauth2/revoke"))
                .andExpect(jsonPath("$.introspection_endpoint").value(ISSUER + "/oauth2/introspect"));
    }

    @Test
    void advertisesTheAuthorizationCodeFlowWithPkceS256Only() throws Exception {
        this.mockMvc.perform(get("/.well-known/oauth-authorization-server"))
                .andExpect(jsonPath("$.response_types_supported").value(hasItem("code")))
                .andExpect(jsonPath("$.grant_types_supported").value(hasItems("authorization_code", "refresh_token")))
                .andExpect(jsonPath("$.code_challenge_methods_supported").value(hasItem("S256")))
                .andExpect(jsonPath("$.code_challenge_methods_supported").value(not(hasItem("plain"))))
                .andExpect(jsonPath("$.token_endpoint_auth_methods_supported").value(hasItem("client_secret_basic")));
    }

    @Test
    void doesNotAdvertiseDynamicClientRegistration() throws Exception {
        this.mockMvc.perform(get("/.well-known/oauth-authorization-server"))
                .andExpect(jsonPath("$.registration_endpoint").doesNotExist());
    }

    @Test
    void doesNotOpenTheRegistrationEndpoint() throws Exception {
        this.mockMvc.perform(post("/oauth2/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"client_name":"rogue","redirect_uris":["https://attacker.example/cb"],
                                 "grant_types":["authorization_code"]}
                                """))
                .andExpect(status().is4xxClientError());
    }

    @Test
    void doesNotServeOpenIdConnectDiscovery() throws Exception {
        // OIDC is off: MCP only needs RFC 8414, and mcp-authorization-server's resource-audience customizer
        // skips access tokens that carry the openid scope. The configurer answers 404 here on purpose, so a
        // resource server's issuer discovery falls through to RFC 8414 instead of following a login redirect.
        this.mockMvc.perform(get("/.well-known/openid-configuration"))
                .andExpect(status().isNotFound());
    }
}
