package com.feracr.securemcp.mcpserver;

import com.feracr.securemcp.mcpserver.security.ToolScopeRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * mcp-server-security's default filter chain fetches the issuer's discovery document and JWKS while the context
 * starts, so the MCP server could not start without a reachable auth-server. Our chain uses Spring Boot's decoder,
 * which waits for the first token: here the issuer points at a port nothing listens on, and the context still
 * starts.
 */
@SpringBootTest(properties = "spring.security.oauth2.resourceserver.jwt.issuer-uri=http://127.0.0.1:1")
class McpServerApplicationTest {

    @Autowired
    private ToolScopeRegistry toolScopes;

    @Test
    void startsWithoutReachingTheAuthorizationServerAndMapsEveryToolToItsScope() {
        assertThat(this.toolScopes.scopeByTool()).containsExactlyInAnyOrderEntriesOf(Map.of(
                "get_order", "orders.read",
                "add_order_note", "orders.annotate",
                "issue_refund", "refunds.issue",
                "delete_customer", "customers.delete"));
    }
}
