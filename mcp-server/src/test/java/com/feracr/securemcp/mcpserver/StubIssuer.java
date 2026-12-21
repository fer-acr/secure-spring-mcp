package com.feracr.securemcp.mcpserver;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.function.UnaryOperator;

/**
 * Stands in for auth-server: serves a discovery document and a JWKS on a random local port, and mints RS256 access
 * tokens shaped like the ones auth-server issues ({@code scope} as a list, {@code aud} = the MCP resource).
 * <p>
 * The MCP server validates them for real (signature, issuer, expiry, audience), with nothing mocked, and the tests
 * do not need a running auth-server.
 */
public final class StubIssuer implements AutoCloseable {

    public static final String MCP_RESOURCE = "http://localhost:8090/mcp";

    private final RSAKey signingKey = generateKey("stub-issuer");

    private final HttpServer server;

    private StubIssuer() throws IOException {
        this.server = HttpServer.create(new InetSocketAddress("localhost", 0), 0);
        final String jwks = new JWKSet(this.signingKey.toPublicJWK()).toString();
        this.server.createContext("/.well-known/openid-configuration", exchange -> respondJson(exchange, """
                {"issuer":"%1$s","jwks_uri":"%1$s/oauth2/jwks","subject_types_supported":["public"]}
                """.formatted(this.uri())));
        this.server.createContext("/oauth2/jwks", exchange -> respondJson(exchange, jwks));
        this.server.start();
    }

    public static StubIssuer start() {
        try {
            return new StubIssuer();
        } catch (final IOException e) {
            throw new IllegalStateException("Could not start the stub issuer", e);
        }
    }

    public String uri() {
        return "http://localhost:" + this.server.getAddress().getPort();
    }

    /**
     * A valid five-minute token for {@code alice} and the MCP resource, with the given scopes.
     */
    public String token(final String... scopes) {
        return this.token(claims -> claims.claim("scope", List.of(scopes)));
    }

    /**
     * A valid token for {@code alice} and the MCP resource, then adjusted by {@code customizer}.
     */
    public String token(final UnaryOperator<JWTClaimsSet.Builder> customizer) {
        return sign(this.signingKey, customizer.apply(this.baseClaims()).build());
    }

    /**
     * Same claims as {@link #token(String...)}, signed with a key this issuer does not publish.
     */
    public String tokenSignedByAnotherKey(final String... scopes) {
        final JWTClaimsSet claims = this.baseClaims().claim("scope", List.of(scopes)).build();
        return sign(generateKey("stub-issuer"), claims);
    }

    @Override
    public void close() {
        this.server.stop(0);
    }

    private JWTClaimsSet.Builder baseClaims() {
        final Instant now = Instant.now();
        return new JWTClaimsSet.Builder()
                .issuer(this.uri())
                .subject("alice")
                .audience(MCP_RESOURCE)
                .issueTime(Date.from(now))
                .notBeforeTime(Date.from(now))
                .expirationTime(Date.from(now.plus(Duration.ofMinutes(5))))
                .claim("client_id", "agent-client");
    }

    private static String sign(final RSAKey key, final JWTClaimsSet claims) {
        try {
            final JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                    .keyID(key.getKeyID())
                    .type(JOSEObjectType.JWT)
                    .build();
            final SignedJWT jwt = new SignedJWT(header, claims);
            jwt.sign(new RSASSASigner(key));
            return jwt.serialize();
        } catch (final JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    private static RSAKey generateKey(final String keyId) {
        try {
            return new RSAKeyGenerator(2048).keyID(keyId).generate();
        } catch (final JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void respondJson(final HttpExchange exchange, final String json) throws IOException {
        final byte[] body = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(200, body.length);
        exchange.getResponseBody().write(body);
        exchange.close();
    }
}
