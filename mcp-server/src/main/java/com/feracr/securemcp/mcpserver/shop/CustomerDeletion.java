package com.feracr.securemcp.mcpserver.shop;

import java.time.Instant;
import java.util.List;

/**
 * What deleting a customer removed. There is no undo.
 */
public record CustomerDeletion(String customerId, List<String> deletedOrderIds, String deletedBy, Instant deletedAt) {

    public CustomerDeletion {
        deletedOrderIds = List.copyOf(deletedOrderIds);
    }
}
