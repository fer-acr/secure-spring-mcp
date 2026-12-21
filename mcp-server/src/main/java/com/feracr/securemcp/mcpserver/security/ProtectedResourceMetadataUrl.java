package com.feracr.securemcp.mcpserver.security;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.web.util.UrlUtils;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * The RFC 9728 metadata URL for the MCP endpoint, as advertised in {@code resource_metadata}: the well-known prefix
 * goes between the host and the resource's path, so {@code /mcp} is described at
 * {@code /.well-known/oauth-protected-resource/mcp}. Built from the request, like the metadata document itself.
 */
public final class ProtectedResourceMetadataUrl {

    private static final String WELL_KNOWN = "/.well-known/oauth-protected-resource";

    private final String resourcePath;

    public ProtectedResourceMetadataUrl(final String resourcePath) {
        this.resourcePath = resourcePath;
    }

    public String resolve(final HttpServletRequest request) {
        return UriComponentsBuilder.fromUriString(UrlUtils.buildFullRequestUrl(request))
                .replacePath(request.getContextPath() + WELL_KNOWN + this.resourcePath)
                .replaceQuery(null)
                .fragment(null)
                .toUriString();
    }
}
