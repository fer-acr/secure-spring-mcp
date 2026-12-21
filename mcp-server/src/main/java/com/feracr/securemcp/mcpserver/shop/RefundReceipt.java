package com.feracr.securemcp.mcpserver.shop;

import java.math.BigDecimal;
import java.time.Instant;

/**
 * What a refund did: how much went back, on whose behalf, and what is left to refund.
 */
public record RefundReceipt(String orderId, BigDecimal amount, String reason, String issuedBy, Instant issuedAt,
                            BigDecimal remainingRefundable) {
}
