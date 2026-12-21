package com.feracr.securemcp.mcpserver.security;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * The OAuth scope a token needs to call this MCP tool. Every {@code @McpTool} method must carry one; the
 * application refuses to start otherwise (see {@link ToolScopeRegistry}).
 */
@Documented
@Target(ElementType.METHOD)
@Retention(RetentionPolicy.RUNTIME)
public @interface RequiredScope {

    String value();
}
