package com.feracr.securemcp.mcpserver.shop;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.List;

/**
 * An order and what support has done with it so far.
 */
public record Order(String id, String customerId, List<String> items, BigDecimal total, BigDecimal refunded,
                    List<OrderNote> notes) {

    public Order {
        items = List.copyOf(items);
        notes = List.copyOf(notes);
    }

    public BigDecimal refundable() {
        return this.total.subtract(this.refunded);
    }

    Order withNote(final OrderNote note) {
        final List<OrderNote> updated = new ArrayList<>(this.notes);
        updated.add(note);
        return new Order(this.id, this.customerId, this.items, this.total, this.refunded, updated);
    }

    Order withRefund(final BigDecimal amount) {
        return new Order(this.id, this.customerId, this.items, this.total, this.refunded.add(amount), this.notes);
    }
}
