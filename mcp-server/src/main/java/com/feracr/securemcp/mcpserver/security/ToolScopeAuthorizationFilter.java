package com.feracr.securemcp.mcpserver.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Per-tool least privilege on the HTTP request, so a missing scope is an HTTP {@code 403} with
 * {@code WWW-Authenticate: Bearer error="insufficient_scope", scope="..."}, which is what MCP clients act on for
 * scope step-up. Checking inside the tool instead would turn the refusal into a tool error inside a {@code 200}.
 * <p>
 * Runs after Spring Security's authorization filter, so every request here already carries a valid token.
 * It reads POSTs to the MCP endpoint and, for every {@code tools/call} in them, requires the scope the tool declares
 * with {@link RequiredScope}. Other methods ({@code initialize}, {@code tools/list}, notifications) only need a
 * valid token. It fails closed: a tool without a declared scope is refused, and a body this filter cannot read
 * unambiguously (not JSON, duplicate keys, a {@code tools/call} without a name) is a {@code 400}, so the MCP
 * transport never acts on a message this filter has not checked.
 */
public final class ToolScopeAuthorizationFilter extends OncePerRequestFilter {

    private static final int MAX_BODY_BYTES = 1024 * 1024;

    private static final String TOOLS_CALL = "tools/call";

    private final ToolScopeRegistry toolScopes;

    private final ProtectedResourceMetadataUrl metadataUrl;

    private final RequestMatcher mcpPost;

    private final JsonMapper jsonMapper = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .build();

    public ToolScopeAuthorizationFilter(final ToolScopeRegistry toolScopes, final String mcpEndpoint,
                                        final ProtectedResourceMetadataUrl metadataUrl) {
        this.toolScopes = toolScopes;
        this.metadataUrl = metadataUrl;
        this.mcpPost = PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, mcpEndpoint);
    }

    @Override
    protected void doFilterInternal(final HttpServletRequest request, final HttpServletResponse response,
                                    final FilterChain chain) throws ServletException, IOException {
        if (!this.mcpPost.matches(request)) {
            chain.doFilter(request, response);
            return;
        }
        final byte[] body = request.getInputStream().readNBytes(MAX_BODY_BYTES + 1);
        if (body.length > MAX_BODY_BYTES) {
            response.sendError(HttpStatus.CONTENT_TOO_LARGE.value());
            return;
        }
        final Optional<List<String>> calledTools = this.calledTools(body);
        if (calledTools.isEmpty()) {
            response.sendError(HttpStatus.BAD_REQUEST.value(), "Unreadable JSON-RPC message");
            return;
        }
        final Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        for (final String tool : calledTools.get()) {
            final Optional<String> scope = this.toolScopes.scopeFor(tool);
            if (scope.isEmpty() || !hasScope(authentication, scope.get())) {
                this.refuse(request, response, scope);
                return;
            }
        }
        chain.doFilter(new CachedBodyRequest(request, body), response);
    }

    /**
     * @return the names of the tools called in the message (a single JSON-RPC message or a batch), or empty if
     * the body cannot be read unambiguously.
     */
    private Optional<List<String>> calledTools(final byte[] body) {
        final JsonNode root;
        try {
            root = this.jsonMapper.readTree(body);
        } catch (final JacksonException e) {
            return Optional.empty();
        }
        final List<JsonNode> messages = new ArrayList<>();
        if (root != null && root.isArray()) {
            root.forEach(messages::add);
        } else if (root != null && root.isObject()) {
            messages.add(root);
        } else {
            return Optional.empty();
        }
        final List<String> tools = new ArrayList<>();
        for (final JsonNode message : messages) {
            if (!message.isObject()) {
                return Optional.empty();
            }
            final JsonNode method = message.get("method");
            if (method == null || !method.isString() || !TOOLS_CALL.equals(method.asString())) {
                continue;
            }
            final JsonNode params = message.get("params");
            final JsonNode name = params == null ? null : params.get("name");
            if (name == null || !name.isString()) {
                return Optional.empty();
            }
            tools.add(name.asString());
        }
        return Optional.of(tools);
    }

    private static boolean hasScope(final Authentication authentication, final String scope) {
        if (authentication == null) {
            return false;
        }
        final String authority = "SCOPE_" + scope;
        for (final GrantedAuthority granted : authentication.getAuthorities()) {
            if (authority.equals(granted.getAuthority())) {
                return true;
            }
        }
        return false;
    }

    private void refuse(final HttpServletRequest request, final HttpServletResponse response,
                        final Optional<String> scope) {
        final StringBuilder challenge = new StringBuilder("Bearer error=\"insufficient_scope\"");
        if (scope.isPresent()) {
            challenge.append(", error_description=\"Calling this tool requires the ")
                    .append(scope.get())
                    .append(" scope\", scope=\"")
                    .append(scope.get())
                    .append('"');
        } else {
            // Never echo the requested name: it is attacker-controlled and would end up in a header.
            challenge.append(", error_description=\"No scope grants access to this tool\"");
        }
        challenge.append(", resource_metadata=\"").append(this.metadataUrl.resolve(request)).append('"');
        response.setHeader(HttpHeaders.WWW_AUTHENTICATE, challenge.toString());
        response.setStatus(HttpStatus.FORBIDDEN.value());
    }
}
