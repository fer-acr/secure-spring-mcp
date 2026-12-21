package com.feracr.securemcp.mcpserver;

import com.feracr.securemcp.mcpserver.shop.ShopStore;
import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.client.transport.McpHttpClientTransportAuthorizationException;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpHeaders;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.math.BigDecimal;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Calls the tools the way an agent would, with the MCP Java SDK client over streamable HTTP and a bearer token.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ToolCallTest {

    private static final StubIssuer ISSUER = StubIssuer.start();

    @LocalServerPort
    private int port;

    @Autowired
    private ShopStore shopStore;

    @DynamicPropertySource
    static void issuer(final DynamicPropertyRegistry registry) {
        registry.add("spring.security.oauth2.resourceserver.jwt.issuer-uri", ISSUER::uri);
    }

    @AfterAll
    static void stopIssuer() {
        ISSUER.close();
    }

    @Test
    void listsEveryToolToAnyValidToken() {
        try (McpSyncClient client = this.client(ISSUER.token("orders.read"))) {
            client.initialize();

            assertThat(client.listTools().tools())
                    .extracting(McpSchema.Tool::name)
                    .containsExactlyInAnyOrder("get_order", "add_order_note", "issue_refund", "delete_customer");
        }
    }

    @Test
    void callsAToolTheTokenIsScopedFor() {
        try (McpSyncClient client = this.client(ISSUER.token("orders.read"))) {
            client.initialize();

            final McpSchema.CallToolResult result = client.callTool(
                    new McpSchema.CallToolRequest("get_order", Map.of("orderId", "O-5002")));

            assertThat(result.isError()).isNotEqualTo(Boolean.TRUE);
            assertThat(text(result)).contains("O-5002", "Water bottle");
        }
    }

    @Test
    void signsAWriteWithTheTokensSubject() {
        try (McpSyncClient client = this.client(ISSUER.token("orders.annotate"))) {
            client.initialize();

            final McpSchema.CallToolResult result = client.callTool(new McpSchema.CallToolRequest("add_order_note",
                    Map.of("orderId", "O-5003", "note", "Customer asked about delivery")));

            assertThat(result.isError()).isNotEqualTo(Boolean.TRUE);
            assertThat(this.shopStore.findOrder("O-5003").orElseThrow().notes())
                    .anySatisfy(note -> assertThat(note.author()).isEqualTo("alice"));
        }
    }

    @Test
    void refusesAToolOutsideTheTokensScopesBeforeItRuns() {
        try (McpSyncClient client = this.client(ISSUER.token("orders.read"))) {
            client.initialize();

            assertThatThrownBy(() -> client.callTool(new McpSchema.CallToolRequest("issue_refund",
                    Map.of("orderId", "O-5001", "amount", 50, "reason", "agent overreach"))))
                    .hasStackTraceContaining(McpHttpClientTransportAuthorizationException.class.getSimpleName());
        }
        assertThat(this.shopStore.findOrder("O-5001").orElseThrow().refunded()).isEqualByComparingTo(BigDecimal.ZERO);
    }

    private McpSyncClient client(final String token) {
        final HttpClientStreamableHttpTransport transport = HttpClientStreamableHttpTransport
                .builder("http://localhost:" + this.port)
                .httpRequestCustomizer((request, method, endpoint, body, context) ->
                        request.header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .build();
        return McpClient.sync(transport).build();
    }

    private static String text(final McpSchema.CallToolResult result) {
        final StringBuilder text = new StringBuilder();
        for (final McpSchema.Content content : result.content()) {
            if (content instanceof final McpSchema.TextContent textContent) {
                text.append(textContent.text());
            }
        }
        return text.toString();
    }
}
