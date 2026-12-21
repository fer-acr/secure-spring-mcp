package com.feracr.securemcp.mcpserver.tools;

import com.feracr.securemcp.mcpserver.security.RequiredScope;
import com.feracr.securemcp.mcpserver.shop.CustomerDeletion;
import com.feracr.securemcp.mcpserver.shop.Order;
import com.feracr.securemcp.mcpserver.shop.RefundReceipt;
import com.feracr.securemcp.mcpserver.shop.ShopStore;
import org.springframework.ai.mcp.annotation.McpTool;
import org.springframework.ai.mcp.annotation.McpTool.McpAnnotations;
import org.springframework.ai.mcp.annotation.McpToolParam;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;

import java.math.BigDecimal;

/**
 * The support desk's tools, one scope each. Scopes are enforced on the HTTP request by
 * {@link com.feracr.securemcp.mcpserver.security.ToolScopeAuthorizationFilter}, before the call reaches this class.
 */
@Component
public class SupportDeskTools {

    private final ShopStore store;

    public SupportDeskTools(final ShopStore store) {
        this.store = store;
    }

    @RequiredScope(ToolScopes.ORDERS_READ)
    @McpTool(name = "get_order",
            description = "Look up an order by id: customer, items, total, amount already refunded and notes.",
            annotations = @McpAnnotations(title = "Get order", readOnlyHint = true, destructiveHint = false,
                    idempotentHint = true, openWorldHint = false))
    public Order getOrder(@McpToolParam(description = "Order id, for example O-5001") final String orderId) {
        return this.store.findOrder(orderId)
                .orElseThrow(() -> new IllegalArgumentException("No order " + orderId));
    }

    @RequiredScope(ToolScopes.ORDERS_ANNOTATE)
    @McpTool(name = "add_order_note",
            description = "Add an internal note to an order. The note is signed with the user the agent acts for.",
            annotations = @McpAnnotations(title = "Add order note", readOnlyHint = false, destructiveHint = false,
                    idempotentHint = false, openWorldHint = false))
    public Order addOrderNote(@McpToolParam(description = "Order id, for example O-5001") final String orderId,
                              @McpToolParam(description = "The note text") final String note) {
        return this.store.addNote(orderId, note, currentUser());
    }

    @RequiredScope(ToolScopes.REFUNDS_ISSUE)
    @McpTool(name = "issue_refund",
            description = "Refund part or all of an order to the customer's original payment method. Moves money.",
            annotations = @McpAnnotations(title = "Issue refund", readOnlyHint = false, destructiveHint = true,
                    idempotentHint = false, openWorldHint = true))
    public RefundReceipt issueRefund(
            @McpToolParam(description = "Order id, for example O-5001") final String orderId,
            @McpToolParam(description = "Amount to refund, at most what is left refundable") final BigDecimal amount,
            @McpToolParam(description = "Why the refund is issued") final String reason) {
        return this.store.refund(orderId, amount, reason, currentUser());
    }

    @RequiredScope(ToolScopes.CUSTOMERS_DELETE)
    @McpTool(name = "delete_customer",
            description = "Permanently delete a customer and all of their orders. Cannot be undone.",
            annotations = @McpAnnotations(title = "Delete customer", readOnlyHint = false, destructiveHint = true,
                    idempotentHint = true, openWorldHint = false))
    public CustomerDeletion deleteCustomer(
            @McpToolParam(description = "Customer id, for example C-1001") final String customerId) {
        return this.store.deleteCustomer(customerId, currentUser());
    }

    /**
     * Sync tools run on the request thread in a servlet app (Spring AI turns on immediate execution), so the
     * bearer token's security context is available here.
     */
    private static String currentUser() {
        final Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        return authentication == null ? "unknown" : authentication.getName();
    }
}
