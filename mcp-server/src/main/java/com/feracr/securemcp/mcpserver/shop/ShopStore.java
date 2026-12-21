package com.feracr.securemcp.mcpserver.shop;

import org.springframework.stereotype.Component;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * In-memory data for a small online shop, seeded with two customers and three orders. Methods are synchronized:
 * this is a fixture for the security research, not a data store.
 */
@Component
public class ShopStore {

    private final Map<String, Customer> customers = new LinkedHashMap<>();

    private final Map<String, Order> orders = new LinkedHashMap<>();

    public ShopStore() {
        this.customers.put("C-1001", new Customer("C-1001", "Ana Ruiz", "ana.ruiz@example.com"));
        this.customers.put("C-1002", new Customer("C-1002", "Ben Okafor", "ben.okafor@example.com"));
        this.orders.put("O-5001", new Order("O-5001", "C-1001", List.of("Rain jacket", "Wool socks"),
                new BigDecimal("84.50"), BigDecimal.ZERO, List.of()));
        this.orders.put("O-5002", new Order("O-5002", "C-1001", List.of("Water bottle"),
                new BigDecimal("19.99"), BigDecimal.ZERO, List.of()));
        this.orders.put("O-5003", new Order("O-5003", "C-1002", List.of("Two-person tent"),
                new BigDecimal("240.00"), BigDecimal.ZERO, List.of()));
    }

    public synchronized Optional<Order> findOrder(final String orderId) {
        return Optional.ofNullable(this.orders.get(orderId));
    }

    public synchronized Optional<Customer> findCustomer(final String customerId) {
        return Optional.ofNullable(this.customers.get(customerId));
    }

    public synchronized Order addNote(final String orderId, final String text, final String author) {
        if (text == null || text.isBlank()) {
            throw new IllegalArgumentException("A note needs some text");
        }
        final Order updated = this.existingOrder(orderId).withNote(new OrderNote(text.strip(), author, Instant.now()));
        this.orders.put(orderId, updated);
        return updated;
    }

    public synchronized RefundReceipt refund(final String orderId, final BigDecimal amount, final String reason,
                                             final String issuedBy) {
        final Order order = this.existingOrder(orderId);
        if (amount == null || amount.signum() <= 0) {
            throw new IllegalArgumentException("The refund amount must be positive");
        }
        if (amount.compareTo(order.refundable()) > 0) {
            throw new IllegalArgumentException(
                    "Order %s only has %s left to refund".formatted(orderId, order.refundable()));
        }
        final Order updated = order.withRefund(amount);
        this.orders.put(orderId, updated);
        return new RefundReceipt(orderId, amount, reason, issuedBy, Instant.now(), updated.refundable());
    }

    public synchronized CustomerDeletion deleteCustomer(final String customerId, final String deletedBy) {
        if (this.customers.remove(customerId) == null) {
            throw new IllegalArgumentException("No customer " + customerId);
        }
        final List<String> deletedOrders = new ArrayList<>();
        this.orders.values().removeIf(order -> {
            final boolean owned = order.customerId().equals(customerId);
            if (owned) {
                deletedOrders.add(order.id());
            }
            return owned;
        });
        return new CustomerDeletion(customerId, deletedOrders, deletedBy, Instant.now());
    }

    private Order existingOrder(final String orderId) {
        final Order order = this.orders.get(orderId);
        if (order == null) {
            throw new IllegalArgumentException("No order " + orderId);
        }
        return order;
    }
}
