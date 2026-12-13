package com.teamon5.gateway.config;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class GatewayOpenApiRewriterTest {

    private final ObjectMapper objectMapper = new ObjectMapper();
    private final GatewayOpenApiRewriter rewriter = new GatewayOpenApiRewriter(objectMapper);

    @Test
    void identityHeaderBecomesAccessTokenAndServerIsGateway() throws Exception {
        String spec = """
                {
                  "openapi": "3.0.1",
                  "servers": [{ "url": "http://localhost:54321" }],
                  "paths": {
                    "/api/v1/auth/login": {
                      "post": {
                        "parameters": [{ "name": "page", "in": "query", "schema": { "type": "integer" } }]
                      }
                    },
                    "/api/v1/profiles/me": {
                      "parameters": [{ "$ref": "#/components/parameters/AccountId" }],
                      "get": {
                        "parameters": [{ "name": "X-Account-Id", "in": "header", "required": false, "schema": { "type": "string" } }]
                      },
                      "patch": {
                        "parameters": [{ "name": "X-User-Id", "in": "header", "schema": { "type": "string" } }]
                      }
                    },
                    "/api/v1/auth/logout": {
                      "post": {
                        "parameters": [{ "name": "Authorization", "in": "header", "schema": { "type": "string" } }]
                      }
                    }
                  },
                  "components": {
                    "parameters": {
                      "AccountId": { "name": "X-Account-Id", "in": "header", "schema": { "type": "string" } }
                    }
                  }
                }
                """;

        JsonNode rewritten = objectMapper.readTree(rewriter.rewrite(spec, "http://localhost:8080"));

        assertThat(rewritten.get("servers").get(0).get("url").asText()).isEqualTo("http://localhost:8080");
        JsonNode login = rewritten.get("paths").get("/api/v1/auth/login").get("post");
        assertThat(login.has("security")).isFalse();
        assertThat(login.get("parameters").get(0).get("name").asText()).isEqualTo("page");

        JsonNode profile = rewritten.get("paths").get("/api/v1/profiles/me");
        assertThat(profile.has("parameters")).isFalse();
        assertThat(profile.get("get").has("parameters")).isFalse();
        assertThat(profile.get("get").get("security").get(0).has(GatewayOpenApiRewriter.ACCESS_TOKEN_SCHEME)).isTrue();
        assertThat(profile.get("patch").get("security").get(0).has(GatewayOpenApiRewriter.ACCESS_TOKEN_SCHEME)).isTrue();
        assertThat(rewritten.get("paths").get("/api/v1/auth/logout").get("post").has("parameters")).isFalse();
        assertThat(rewritten.get("components").get("securitySchemes").has(GatewayOpenApiRewriter.ACCESS_TOKEN_SCHEME)).isTrue();
    }

    @Test
    void apiWithoutIdentityHeaderFollowsGatewayTokenRule() throws Exception {
        String spec = """
                {
                  "openapi": "3.0.1",
                  "paths": {
                    "/api/v1/notifications": {
                      "get": { "parameters": [{ "name": "cursor", "in": "query", "schema": { "type": "string" } }] }
                    },
                    "/api/v1/admin/notifications/templates/{templateId}": { "patch": {} },
                    "/api/v1/seller/shops/{shopId}/lives": { "post": {} },
                    "/api/v1/products": { "get": {}, "post": {} },
                    "/api/v1/auth/login": { "post": {} },
                    "/internal/profiles": { "post": {} }
                  }
                }
                """;

        JsonNode paths = objectMapper.readTree(rewriter.rewrite(spec, "http://localhost:8080")).get("paths");

        assertThat(requiresToken(paths, "/api/v1/notifications", "get")).isTrue();
        assertThat(paths.get("/api/v1/notifications").get("get").get("parameters").get(0).get("name").asText())
                .isEqualTo("cursor");
        assertThat(requiresToken(paths, "/api/v1/admin/notifications/templates/{templateId}", "patch")).isTrue();
        assertThat(requiresToken(paths, "/api/v1/seller/shops/{shopId}/lives", "post")).isTrue();
        assertThat(requiresToken(paths, "/api/v1/products", "post")).isTrue();
        assertThat(requiresToken(paths, "/api/v1/products", "get")).isFalse();
        assertThat(requiresToken(paths, "/api/v1/auth/login", "post")).isFalse();
        assertThat(requiresToken(paths, "/internal/profiles", "post")).isFalse();
    }

    @Test
    void serviceBearerSchemeIsMergedIntoAccessToken() throws Exception {
        String spec = """
                {
                  "openapi": "3.0.1",
                  "security": [{ "bearerAuth": [] }],
                  "paths": {
                    "/api/v1/auth/logout": {
                      "post": { "security": [{ "bearerAuth": [] }, { "accessToken": [] }] }
                    },
                    "/api/v1/auth/login": { "post": {} }
                  },
                  "components": {
                    "securitySchemes": {
                      "bearerAuth": { "type": "http", "scheme": "bearer", "bearerFormat": "JWT" },
                      "apiKey": { "type": "apiKey", "in": "header", "name": "X-Api-Key" }
                    }
                  }
                }
                """;

        JsonNode rewritten = objectMapper.readTree(rewriter.rewrite(spec, "http://localhost:8080"));

        JsonNode schemes = rewritten.get("components").get("securitySchemes");
        assertThat(schemes.has("bearerAuth")).isFalse();
        assertThat(schemes.has("apiKey")).isTrue();
        assertThat(schemes.has(GatewayOpenApiRewriter.ACCESS_TOKEN_SCHEME)).isTrue();
        JsonNode logoutSecurity = rewritten.get("paths").get("/api/v1/auth/logout").get("post").get("security");
        assertThat(logoutSecurity).hasSize(1);
        assertThat(logoutSecurity.get(0).has(GatewayOpenApiRewriter.ACCESS_TOKEN_SCHEME)).isTrue();
        assertThat(rewritten.get("security").get(0).has(GatewayOpenApiRewriter.ACCESS_TOKEN_SCHEME)).isTrue();
        assertThat(rewritten.get("paths").get("/api/v1/auth/login").get("post").has("security")).isFalse();
    }

    private static boolean requiresToken(JsonNode paths, String path, String method) {
        JsonNode security = paths.get(path).get(method).get("security");
        if (security == null) {
            return false;
        }
        for (JsonNode requirement : security) {
            if (requirement.has(GatewayOpenApiRewriter.ACCESS_TOKEN_SCHEME)) {
                return true;
            }
        }
        return false;
    }
}
