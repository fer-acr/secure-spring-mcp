package com.feracr.securemcp.mcpserver.security;

import org.springframework.ai.mcp.annotation.McpTool;
import org.springframework.ai.mcp.server.common.autoconfigure.annotations.McpServerAnnotationScannerAutoConfiguration.ServerMcpAnnotatedBeans;
import org.springframework.aop.support.AopUtils;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.stereotype.Component;
import org.springframework.util.ReflectionUtils;

import java.lang.reflect.Method;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Tool name to required scope, read from the beans Spring AI's annotation scanner registers as MCP tools.
 * Startup fails if a tool has no {@link RequiredScope}, has no explicit name, or shares its name with another
 * tool, so a new tool cannot ship unprotected by accident.
 */
@Component
public class ToolScopeRegistry {

    private final Map<String, String> scopeByTool;

    public ToolScopeRegistry(final ServerMcpAnnotatedBeans annotatedBeans) {
        final Map<String, String> scopes = new LinkedHashMap<>();
        for (final Object bean : annotatedBeans.getBeansByAnnotation(McpTool.class)) {
            ReflectionUtils.doWithMethods(AopUtils.getTargetClass(bean),
                    method -> register(scopes, method),
                    method -> AnnotatedElementUtils.hasAnnotation(method, McpTool.class));
        }
        this.scopeByTool = Collections.unmodifiableMap(scopes);
    }

    /**
     * @return the scope that guards the tool, or empty if no tool has that name.
     */
    public Optional<String> scopeFor(final String toolName) {
        return Optional.ofNullable(this.scopeByTool.get(toolName));
    }

    public Set<String> allScopes() {
        return Collections.unmodifiableSet(new LinkedHashSet<>(this.scopeByTool.values()));
    }

    public Map<String, String> scopeByTool() {
        return this.scopeByTool;
    }

    private static void register(final Map<String, String> scopes, final Method method) {
        final McpTool tool = AnnotatedElementUtils.findMergedAnnotation(method, McpTool.class);
        final RequiredScope scope = AnnotatedElementUtils.findMergedAnnotation(method, RequiredScope.class);
        final String where = method.getDeclaringClass().getSimpleName() + "#" + method.getName();
        if (tool == null || tool.name().isBlank()) {
            throw new IllegalStateException("MCP tool " + where + " must declare an explicit name");
        }
        if (scope == null || scope.value().isBlank()) {
            throw new IllegalStateException("MCP tool " + where + " must declare a @RequiredScope");
        }
        if (scopes.putIfAbsent(tool.name(), scope.value()) != null) {
            throw new IllegalStateException("Two MCP tools are named " + tool.name());
        }
    }
}
