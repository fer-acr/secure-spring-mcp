package com.feracr.securemcp.mcpserver.shop;

import java.time.Instant;

/**
 * A note on an order. {@code author} is the subject of the access token, so a note shows on whose behalf the
 * agent wrote it.
 */
public record OrderNote(String text, String author, Instant createdAt) {
}
