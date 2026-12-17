package com.feracr.securemcp.mcpserver;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPublicKey;

/**
 * mcp-server-security builds its JWT decoder while the context starts, fetching both the issuer's
 * discovery document and its JWKS (to learn the signing algorithms). Plain Spring Boot would defer both
 * until the first token. So this test serves a stub issuer with a throwaway RSA key.
 */
@SpringBootTest
class McpServerApplicationTest {

    private static final HttpServer ISSUER = startStubIssuer();

    @DynamicPropertySource
    static void issuer(final DynamicPropertyRegistry registry) {
        registry.add("spring.security.oauth2.resourceserver.jwt.issuer-uri", McpServerApplicationTest::issuerUri);
    }

    @AfterAll
    static void stopIssuer() {
        ISSUER.stop(0);
    }

    @Test
    void contextLoads() {
    }

    private static String issuerUri() {
        return "http://localhost:" + ISSUER.getAddress().getPort();
    }

    private static HttpServer startStubIssuer() {
        try {
            final var jwks = new JWKSet(new RSAKey.Builder(rsaPublicKey()).keyID("test").build()).toString();
            final var server = HttpServer.create(new InetSocketAddress("localhost", 0), 0);
            server.createContext("/.well-known/openid-configuration", exchange -> {
                final var issuer = "http://localhost:" + server.getAddress().getPort();
                respondJson(exchange, """
                        {"issuer":"%s","jwks_uri":"%s/oauth2/jwks","subject_types_supported":["public"]}
                        """.formatted(issuer, issuer));
            });
            server.createContext("/oauth2/jwks", exchange -> respondJson(exchange, jwks));
            server.start();
            return server;
        } catch (final IOException e) {
            throw new IllegalStateException("Could not start the stub issuer", e);
        }
    }

    private static RSAPublicKey rsaPublicKey() {
        try {
            final var generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return (RSAPublicKey) generator.generateKeyPair().getPublic();
        } catch (final NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void respondJson(final HttpExchange exchange, final String json) throws IOException {
        final var body = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(200, body.length);
        exchange.getResponseBody().write(body);
        exchange.close();
    }
}
