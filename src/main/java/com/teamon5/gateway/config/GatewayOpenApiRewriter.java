package com.teamon5.gateway.config;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.teamon5.gateway.security.AccessIdentityGatewayFilter;
import org.springframework.http.HttpMethod;

/**
 * 서비스가 직접 공개하는 문서의 계정 헤더를 게이트웨이 입구 기준으로 바꾼다.
 * 호출자는 액세스 토큰만 넣고, 계정 헤더는 게이트웨이가 토큰에서 채운다.
 * 토큰 요구는 게이트웨이 필터와 같은 경로 규칙으로 붙인다. common-auth 의 {@code @CurrentUser} 처럼
 * 계정 헤더를 문서에 드러내지 않는 API 도 Swagger 가 토큰을 실어 보내야 하기 때문이다.
 */
final class GatewayOpenApiRewriter {

    static final String ACCESS_TOKEN_SCHEME = "accessToken";

    private static final Set<String> METHODS = Set.of(
            "get", "post", "put", "patch", "delete", "head", "options", "trace");
    private static final Set<String> IDENTITY_HEADERS = Set.of(
            "x-account-id", "x-user-id", "x-user-uuid", "x-internal-token", "authorization");

    private final ObjectMapper objectMapper;

    GatewayOpenApiRewriter(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    String rewrite(String body, String gatewayOrigin) {
        try {
            JsonNode root = objectMapper.readTree(body);
            if (!(root instanceof ObjectNode document)) {
                return body;
            }
            replaceServer(document, gatewayOrigin);
            Set<String> mergedSchemes = addAccessTokenScheme(document);
            replaceSecurityNames(document, mergedSchemes);
            JsonNode paths = document.get("paths");
            if (paths instanceof ObjectNode pathItems) {
                pathItems.properties().forEach(entry -> {
                    replaceOperationSecurityNames(entry.getValue(), mergedSchemes);
                    rewritePath(document, entry.getKey(), entry.getValue());
                });
            }
            return objectMapper.writeValueAsString(document);
        } catch (Exception exception) {
            return body;
        }
    }

    private void replaceServer(ObjectNode document, String gatewayOrigin) {
        ArrayNode servers = objectMapper.createArrayNode();
        ObjectNode server = objectMapper.createObjectNode();
        server.put("url", gatewayOrigin);
        server.put("description", "게이트웨이. 액세스 토큰을 계정 헤더로 바꿔 서비스에 전달한다.");
        servers.add(server);
        document.set("servers", servers);
    }

    /**
     * 서비스가 따로 정의한 HTTP Bearer 스키마(예: bearerAuth)는 지우고 accessToken 하나만 남긴다.
     * Swagger UI 는 스키마 이름별로 토큰을 기억하므로, 이름이 하나여야 한 번 넣은 토큰이 모든 서비스 화면에 이어진다.
     *
     * @return 지운 스키마 이름. 이 이름을 쓰던 보안 요구는 accessToken 으로 바꾼다.
     */
    private Set<String> addAccessTokenScheme(ObjectNode document) {
        ObjectNode components = document.withObject("components");
        ObjectNode schemes = components.withObject("securitySchemes");
        Set<String> merged = new HashSet<>();
        schemes.properties().forEach(entry -> {
            if (!ACCESS_TOKEN_SCHEME.equals(entry.getKey()) && isBearerScheme(entry.getValue())) {
                merged.add(entry.getKey());
            }
        });
        merged.forEach(schemes::remove);
        ObjectNode scheme = schemes.putObject(ACCESS_TOKEN_SCHEME);
        scheme.put("type", "http");
        scheme.put("scheme", "bearer");
        scheme.put("bearerFormat", "JWT");
        scheme.put("description", "로그인 응답의 accessToken. Bearer 없이 값만 넣는다.");
        return merged;
    }

    private static boolean isBearerScheme(JsonNode scheme) {
        return "http".equalsIgnoreCase(text(scheme, "type")) && "bearer".equalsIgnoreCase(text(scheme, "scheme"));
    }

    private void replaceOperationSecurityNames(JsonNode pathItem, Set<String> mergedSchemes) {
        if (!(pathItem instanceof ObjectNode path)) {
            return;
        }
        path.properties().forEach(entry -> {
            if (METHODS.contains(entry.getKey())) {
                replaceSecurityNames(entry.getValue(), mergedSchemes);
            }
        });
    }

    /**
     * 지운 스키마를 가리키는 보안 요구를 accessToken 으로 바꾸고, 같아진 요구는 하나만 남긴다.
     */
    private void replaceSecurityNames(JsonNode node, Set<String> mergedSchemes) {
        if (mergedSchemes.isEmpty() || !(node instanceof ObjectNode owner)
                || !(owner.get("security") instanceof ArrayNode security)) {
            return;
        }
        List<JsonNode> rewritten = new ArrayList<>();
        for (JsonNode requirement : security) {
            if (!(requirement instanceof ObjectNode original)) {
                rewritten.add(requirement);
                continue;
            }
            ObjectNode replaced = objectMapper.createObjectNode();
            original.properties().forEach(entry -> {
                String name = mergedSchemes.contains(entry.getKey()) ? ACCESS_TOKEN_SCHEME : entry.getKey();
                replaced.set(name, entry.getValue());
            });
            if (!rewritten.contains(replaced)) {
                rewritten.add(replaced);
            }
        }
        security.removeAll();
        security.addAll(rewritten);
    }

    private void rewritePath(ObjectNode document, String pathTemplate, JsonNode pathItem) {
        if (!(pathItem instanceof ObjectNode path)) {
            return;
        }
        boolean pathNeedsToken = removeIdentityParameters(document, path);
        path.properties().forEach(entry -> {
            if (!METHODS.contains(entry.getKey()) || !(entry.getValue() instanceof ObjectNode operation)) {
                return;
            }
            boolean operationNeedsToken = removeIdentityParameters(document, operation);
            if (pathNeedsToken || operationNeedsToken || gatewayRequiresToken(entry.getKey(), pathTemplate)) {
                requireAccessToken(operation);
            }
        });
    }

    private static boolean gatewayRequiresToken(String method, String pathTemplate) {
        return AccessIdentityGatewayFilter.requiresAccessToken(
                HttpMethod.valueOf(method.toUpperCase(Locale.ROOT)), pathTemplate);
    }

    private boolean removeIdentityParameters(ObjectNode document, ObjectNode node) {
        JsonNode parameters = node.get("parameters");
        if (!(parameters instanceof ArrayNode originals) || originals.isEmpty()) {
            return false;
        }
        ArrayNode kept = objectMapper.createArrayNode();
        boolean removed = false;
        for (JsonNode parameter : originals) {
            if (isIdentityHeader(document, parameter)) {
                removed = true;
            } else {
                kept.add(parameter);
            }
        }
        if (kept.isEmpty()) {
            node.remove("parameters");
        } else {
            node.set("parameters", kept);
        }
        return removed;
    }

    private boolean isIdentityHeader(ObjectNode document, JsonNode parameter) {
        JsonNode resolved = resolve(document, parameter);
        if (resolved == null || !resolved.isObject()) {
            return false;
        }
        if (!"header".equalsIgnoreCase(text(resolved, "in"))) {
            return false;
        }
        String name = text(resolved, "name");
        return name != null && IDENTITY_HEADERS.contains(name.toLowerCase(Locale.ROOT));
    }

    private JsonNode resolve(ObjectNode document, JsonNode parameter) {
        String ref = text(parameter, "$ref");
        if (ref == null || !ref.startsWith("#/")) {
            return parameter;
        }
        JsonNode current = document;
        for (String token : ref.substring(2).split("/")) {
            if (current == null) {
                return null;
            }
            current = current.get(token.replace("~1", "/").replace("~0", "~"));
        }
        return current;
    }

    private void requireAccessToken(ObjectNode operation) {
        ArrayNode security = operation.withArray("security");
        for (JsonNode requirement : security) {
            if (requirement.has(ACCESS_TOKEN_SCHEME)) {
                return;
            }
        }
        ObjectNode requirement = security.addObject();
        requirement.putArray(ACCESS_TOKEN_SCHEME);
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node.get(field);
        if (value == null || value.isNull()) {
            return null;
        }
        String text = value.asText();
        return text.isBlank() ? null : text;
    }
}
