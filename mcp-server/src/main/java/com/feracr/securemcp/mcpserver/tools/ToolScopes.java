package com.feracr.securemcp.mcpserver.tools;

/**
 * One OAuth scope per tool, from least to most dangerous. The auth-server registers the same names for the
 * agent client.
 */
public final class ToolScopes {

    /** Read an order. */
    public static final String ORDERS_READ = "orders.read";

    /** Add a note to an order: a write, but low impact. */
    public static final String ORDERS_ANNOTATE = "orders.annotate";

    /** Send money back to a customer. */
    public static final String REFUNDS_ISSUE = "refunds.issue";

    /** Delete a customer and all their orders, irreversibly. */
    public static final String CUSTOMERS_DELETE = "customers.delete";

    private ToolScopes() {
    }
}
