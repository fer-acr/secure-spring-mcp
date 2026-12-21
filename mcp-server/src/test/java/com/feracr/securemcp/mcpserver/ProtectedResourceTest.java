package com.feracr.securemcp.mcpserver;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;

import static org.hamcrest.Matchers.allOf;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The HTTP contract of the MCP server as an OAuth 2.1 resource server: the 401 challenge, the RFC 9728 metadata it
 * points to, token validation, and per-tool scope refusals. Tokens are real JWTs from {@link StubIssuer}.
 */
@SpringBootTest
@AutoConfigureMockMvc
class ProtectedResourceTest {

    private static final StubIssuer ISSUER = StubIssuer.start();

    private static final String METADATA_URL = "http://localhost/.well-known/oauth-protected-resource/mcp";

    @Autowired
    private MockMvc mockMvc;

    @DynamicPropertySource
    static void issuer(final DynamicPropertyRegistry registry) {
        registry.add("spring.security.oauth2.resourceserver.jwt.issuer-uri", ISSUER::uri);
    }

    @AfterAll
    static void stopIssuer() {
        ISSUER.close();
    }

    @Test
    void challengesARequestWithoutATokenAndPointsToTheProtectedResourceMetadata() throws Exception {
        // RFC 9728 section 5.1; the value is quoted (RFC 7235 auth-param: a URL is not a token).
        this.mockMvc.perform(mcp(initialize()))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE,
                        "Bearer resource_metadata=\"" + METADATA_URL + "\""));
    }

    @Test
    void challengesAGetWithoutATokenToo() throws Exception {
        this.mockMvc.perform(get("/mcp").accept(MediaType.TEXT_EVENT_STREAM))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE,
                        "Bearer resource_metadata=\"" + METADATA_URL + "\""));
    }

    @Test
    void servesTheProtectedResourceMetadata() throws Exception {
        this.mockMvc.perform(get("/.well-known/oauth-protected-resource/mcp"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.resource").value("http://localhost/mcp"))
                .andExpect(jsonPath("$.authorization_servers").value(contains(ISSUER.uri())))
                .andExpect(jsonPath("$.bearer_methods_supported").value(contains("header")))
                .andExpect(jsonPath("$.resource_name").value("Support desk MCP server"))
                .andExpect(jsonPath("$.scopes_supported").value(containsInAnyOrder(
                        "orders.read", "orders.annotate", "refunds.issue", "customers.delete")));
    }

    @Test
    void acceptsAValidTokenEvenWithoutScopesForTheHandshake() throws Exception {
        // initialize / tools/list only need a valid token; only tools/call is scoped.
        this.mockMvc.perform(mcp(initialize()).header(HttpHeaders.AUTHORIZATION, bearer(ISSUER.token())))
                .andExpect(status().isOk());
    }

    @Test
    void rejectsATokenSignedByAnotherKey() throws Exception {
        this.mockMvc.perform(mcp(initialize())
                        .header(HttpHeaders.AUTHORIZATION, bearer(ISSUER.tokenSignedByAnotherKey("orders.read"))))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, allOf(
                        containsString("Bearer error=\"invalid_token\""),
                        containsString("resource_metadata=\"" + METADATA_URL + "\""))));
    }

    @Test
    void rejectsATokenForAnotherAudience() throws Exception {
        final String token = ISSUER.token(claims -> claims
                .audience("http://localhost:8091/mcp")
                .claim("scope", List.of("orders.read")));

        this.mockMvc.perform(mcp(initialize()).header(HttpHeaders.AUTHORIZATION, bearer(token)))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, containsString("invalid_token")));
    }

    @Test
    void rejectsATokenWithoutAudience() throws Exception {
        final String token = ISSUER.token(claims -> claims
                .audience(List.of())
                .claim("scope", List.of("orders.read")));

        this.mockMvc.perform(mcp(initialize()).header(HttpHeaders.AUTHORIZATION, bearer(token)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void rejectsAnExpiredToken() throws Exception {
        final Instant past = Instant.now().minus(Duration.ofHours(1));
        final String token = ISSUER.token(claims -> claims
                .issueTime(Date.from(past))
                .notBeforeTime(Date.from(past))
                .expirationTime(Date.from(past.plus(Duration.ofMinutes(5))))
                .claim("scope", List.of("orders.read")));

        this.mockMvc.perform(mcp(initialize()).header(HttpHeaders.AUTHORIZATION, bearer(token)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void refusesAToolCallWhenTheTokenLacksTheToolsScope() throws Exception {
        final String readOnly = ISSUER.token("orders.read");

        this.mockMvc.perform(mcp(toolCall("issue_refund", """
                        {"orderId":"O-5001","amount":10,"reason":"test"}"""))
                        .header(HttpHeaders.AUTHORIZATION, bearer(readOnly)))
                .andExpect(status().isForbidden())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, allOf(
                        containsString("Bearer error=\"insufficient_scope\""),
                        containsString("scope=\"refunds.issue\""),
                        containsString("resource_metadata=\"" + METADATA_URL + "\""))));
    }

    @Test
    void refusesTheMostDestructiveToolToATokenWithEveryOtherScope() throws Exception {
        final String allButDelete = ISSUER.token("orders.read", "orders.annotate", "refunds.issue");

        this.mockMvc.perform(mcp(toolCall("delete_customer", """
                        {"customerId":"C-1001"}"""))
                        .header(HttpHeaders.AUTHORIZATION, bearer(allButDelete)))
                .andExpect(status().isForbidden())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, containsString("scope=\"customers.delete\"")));
    }

    @Test
    void refusesAToolWithNoDeclaredScopeWithoutEchoingItsName() throws Exception {
        final String everything = ISSUER.token("orders.read", "orders.annotate", "refunds.issue", "customers.delete");

        this.mockMvc.perform(mcp(toolCall("export_all_customers", "{}"))
                        .header(HttpHeaders.AUTHORIZATION, bearer(everything)))
                .andExpect(status().isForbidden())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, allOf(
                        containsString("insufficient_scope"),
                        not(containsString("scope=\"")),
                        not(containsString("export_all_customers")))));
    }

    @Test
    void refusesABatchIfAnyCallInItIsNotCovered() throws Exception {
        final String readOnly = ISSUER.token("orders.read");
        final String batch = "[" + toolCall("get_order", "{\"orderId\":\"O-5001\"}") + ","
                + toolCall("delete_customer", "{\"customerId\":\"C-1001\"}") + "]";

        this.mockMvc.perform(mcp(batch).header(HttpHeaders.AUTHORIZATION, bearer(readOnly)))
                .andExpect(status().isForbidden());
    }

    @Test
    void rejectsAMessageWithDuplicateKeysInsteadOfGuessingWhichToolItCalls() throws Exception {
        // A parser that keeps the first "name" and one that keeps the last would disagree on the tool.
        final String readOnly = ISSUER.token("orders.read");
        final String ambiguous = """
                {"jsonrpc":"2.0","id":7,"method":"tools/call",
                 "params":{"name":"get_order","name":"delete_customer","arguments":{"customerId":"C-1001"}}}""";

        this.mockMvc.perform(mcp(ambiguous).header(HttpHeaders.AUTHORIZATION, bearer(readOnly)))
                .andExpect(status().isBadRequest());
    }

    @Test
    void rejectsABodyThatIsNotJson() throws Exception {
        this.mockMvc.perform(mcp("tools/call delete_customer")
                        .header(HttpHeaders.AUTHORIZATION, bearer(ISSUER.token("orders.read"))))
                .andExpect(status().isBadRequest());
    }

    private static MockHttpServletRequestBuilder mcp(final String body) {
        return post("/mcp")
                .contentType(MediaType.APPLICATION_JSON)
                .accept(MediaType.APPLICATION_JSON, MediaType.TEXT_EVENT_STREAM)
                .content(body);
    }

    private static String initialize() {
        return """
                {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18",
                 "capabilities":{},"clientInfo":{"name":"protected-resource-test","version":"1.0"}}}""";
    }

    private static String toolCall(final String tool, final String arguments) {
        return """
                {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"%s","arguments":%s}}"""
                .formatted(tool, arguments);
    }

    private static String bearer(final String token) {
        return "Bearer " + token;
    }
}
