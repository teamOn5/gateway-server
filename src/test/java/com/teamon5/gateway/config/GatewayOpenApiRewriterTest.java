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
}
