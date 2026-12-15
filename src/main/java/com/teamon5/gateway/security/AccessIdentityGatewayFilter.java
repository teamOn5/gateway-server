package com.teamon5.gateway.security;

import java.time.Duration;
import java.time.Instant;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.server.reactive.ServerHttpRequest;
import com.teamon5.gateway.error.GatewayErrorCode;
import com.teamon5.gateway.error.GatewayErrorResponses;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

@Component
public class AccessIdentityGatewayFilter implements GlobalFilter, Ordered {

    private static final Logger log = LoggerFactory.getLogger(AccessIdentityGatewayFilter.class);

    public static final String ACCOUNT_ID_HEADER = "X-Account-Id";
    public static final String USER_ID_HEADER = "X-User-Id";
    public static final String USER_UUID_HEADER = "X-User-UUID";
    public static final String INTERNAL_TOKEN_HEADER = "X-Internal-Token";
    public static final String USER_ROLE_HEADER = "X-User-Role";
    private static final String ADMIN_API_PREFIX = "/api/v1/admin/";
    private static final String SELLER_API_PREFIX = "/api/v1/seller/";
    private static final String BEARER_PREFIX = "Bearer ";
    private static final String WEBSOCKET_PATH = "/ws";
    private static final String STOMP_PROTOCOL = "v12.stomp";
    private static final String SEC_WEBSOCKET_PROTOCOL = "Sec-WebSocket-Protocol";

    private final GatewayTokenCodec tokenCodec;
    private final RevokedAccessTokenLookup revokedAccessTokenLookup;
    private final InternalTokenSigner internalTokenSigner;
    private final GatewayWebSocketProperties webSocketProperties;

    public AccessIdentityGatewayFilter(
            GatewayTokenCodec tokenCodec,
            RevokedAccessTokenLookup revokedAccessTokenLookup,
            InternalTokenSigner internalTokenSigner,
            GatewayWebSocketProperties webSocketProperties
    ) {
        this.tokenCodec = tokenCodec;
        this.revokedAccessTokenLookup = revokedAccessTokenLookup;
        this.internalTokenSigner = internalTokenSigner;
        this.webSocketProperties = webSocketProperties;
    }

    @Override
    public int getOrder() {
        return -100;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        ServerHttpRequest request = exchange.getRequest();
        if (isWebSocketPath(request.getURI().getPath())) {
            return filterWebSocket(exchange, chain);
        }
        if (!isAllowedRoutePath(request.getURI().getPath())) {
            log.info("게이트웨이 라우트 거절: /api/ 밖 경로 {} {}", request.getMethod(), request.getURI().getPath());
            return notFound(exchange);
        }
        if (!requiresAccessToken(request)) {
            return chain.filter(withoutClientIdentity(exchange, optionalIdentity(request)));
        }
        String token = bearerToken(request.getHeaders().getFirst(HttpHeaders.AUTHORIZATION));
        if (token == null) {
            return unauthorized(exchange);
        }
        GatewayTokenCodec.AccessIdentity identity;
        try {
            identity = tokenCodec.parseAccessToken(token);
        } catch (GatewayTokenCodec.InvalidAccessTokenException exception) {
            return unauthorized(exchange);
        }
        return revokedAccessTokenLookup.isRevoked(identity.tokenId())
                .flatMap(revoked -> {
                    if (Boolean.TRUE.equals(revoked)) {
                        return unauthorized(exchange);
                    }
                    String path = request.getURI().getPath();
                    if (isAdminApi(path) && !identity.isManager()) {
                        log.info("관리자 API 거절: sub={} role={} {} {}",
                                identity.accountId(), identity.role(), request.getMethod(), path);
                        return forbidden(exchange);
                    }
                    if (isSellerApi(path) && !identity.isSellerOrManager()) {
                        log.info("셀러 API 거절: sub={} role={} {} {}",
                                identity.accountId(), identity.role(), request.getMethod(), path);
                        return forbidden(exchange);
                    }
                    log.info("사용자 키 전달: 액세스 토큰 sub={} role={} 를 계정 헤더로 바꿔 {} {} 에 전달",
                            identity.accountId(), identity.role(), request.getMethod(), request.getURI().getPath());
                    return chain.filter(withoutClientIdentity(exchange, identity));
                })
                .onErrorResume(exception -> {
                    log.warn("폐기 목록 조회에 실패해 요청을 거절했습니다");
                    return unauthorized(exchange);
                });
    }

    static boolean requiresAccessToken(ServerHttpRequest request) {
        return requiresAccessToken(request.getMethod(), request.getURI().getPath());
    }

    /**
     * 이 경로가 액세스 토큰을 요구하는지. 통합 Swagger 문서도 같은 규칙으로 토큰 요구를 표시한다.
     */
    public static boolean requiresAccessToken(HttpMethod method, String path) {
        if (HttpMethod.OPTIONS.equals(method) || isPublicInfrastructure(path) || isAuthApi(path)) {
            return false;
        }
        if (isPublicCatalogGet(method, path)) {
            return false;
        }
        return path.startsWith("/api/");
    }

    /**
     * 게이트웨이 라우트로 들어온 요청은 /api/ 경로와 공개 인프라 경로만 통과시킨다.
     * /api/ 밖 경로는 토큰 검사를 받지 않으므로, 그런 라우트가 생겨도 인증을 우회하지 못하게 기본으로 막는다.
     * 게이트웨이 자체 컨트롤러(/, /service-docs, /swagger-services-config)와 actuator 는 이 필터를 거치지 않는다.
     */
    static boolean isAllowedRoutePath(String path) {
        return path.startsWith("/api/") || isPublicInfrastructure(path) || isWebSocketPath(path);
    }

    static boolean isWebSocketPath(String path) {
        return WEBSOCKET_PATH.equals(path) || path.startsWith(WEBSOCKET_PATH + "/");
    }

    /**
     * Sec-WebSocket-Protocol 은 쉼표로 나눈 목록이다. STOMP 버전 표시가 아닌 첫 값을 토큰으로 본다.
     */
    static String websocketToken(String protocolHeader) {
        if (protocolHeader == null) {
            return null;
        }
        for (String part : protocolHeader.split(",")) {
            String value = part.trim();
            if (!value.isEmpty() && !STOMP_PROTOCOL.equals(value)) {
                return value;
            }
        }
        return null;
    }

    static boolean isAdminApi(String path) {
        String normalized = stripTrailingSlash(path);
        return "/api/v1/admin".equals(normalized) || normalized.startsWith(ADMIN_API_PREFIX);
    }

    /**
     * 셀러 API 는 SELLER 또는 MANAGER 만 통과시킨다. 어느 상점의 관리자인지는 각 서비스가 따로 확인한다.
     */
    static boolean isSellerApi(String path) {
        String normalized = stripTrailingSlash(path);
        return "/api/v1/seller".equals(normalized) || normalized.startsWith(SELLER_API_PREFIX);
    }

    private static boolean isAuthApi(String path) {
        String normalized = stripTrailingSlash(path);
        return "/api/v1/auth".equals(normalized) || normalized.startsWith("/api/v1/auth/");
    }

    private static boolean isPublicCatalogGet(HttpMethod method, String rawPath) {
        if (!HttpMethod.GET.equals(method)) {
            return false;
        }
        String path = stripTrailingSlash(rawPath);
        return "/api/v1/lives".equals(path)
                || "/api/v1/products".equals(path)
                || "/api/v1/shortforms".equals(path)
                || "/api/v1/media".equals(path)
                || path.startsWith("/api/v1/media/")
                || path.startsWith("/api/v1/lives/media/")
                || path.startsWith("/api/v1/products/media/");
    }

    private static boolean isPublicInfrastructure(String path) {
        return path.equals("/swagger-ui")
                || path.startsWith("/swagger-ui/")
                || path.equals("/swagger-ui.html")
                || path.equals("/swagger-services-config")
                || path.startsWith("/service-docs/")
                || path.equals("/v3/api-docs")
                || path.startsWith("/v3/api-docs/")
                || path.equals("/actuator/health")
                || path.startsWith("/actuator/health/");
    }

    private static String stripTrailingSlash(String path) {
        if (path.length() > 1 && path.endsWith("/")) {
            return path.substring(0, path.length() - 1);
        }
        return path;
    }

    private static String bearerToken(String authorization) {
        if (authorization == null || !authorization.startsWith(BEARER_PREFIX)) {
            return null;
        }
        String token = authorization.substring(BEARER_PREFIX.length()).trim();
        return token.isEmpty() ? null : token;
    }

    private GatewayTokenCodec.AccessIdentity optionalIdentity(ServerHttpRequest request) {
        String token = bearerToken(request.getHeaders().getFirst(HttpHeaders.AUTHORIZATION));
        if (token == null) {
            return null;
        }
        try {
            return tokenCodec.parseAccessToken(token);
        } catch (GatewayTokenCodec.InvalidAccessTokenException exception) {
            return null;
        }
    }

    /**
     * 클라이언트가 보낸 신원 헤더를 모두 지우고, 토큰에서 읽은 값과 gateway 서명을 다시 넣는다.
     * X-Internal-Token 은 비로그인 요청에도 넣어, 서비스가 gateway 경유 여부를 항상 확인할 수 있게 한다.
     */
    private ServerWebExchange withoutClientIdentity(
            ServerWebExchange exchange,
            GatewayTokenCodec.AccessIdentity identity
    ) {
        ServerHttpRequest request = exchange.getRequest().mutate()
                .headers(headers -> {
                    headers.remove(ACCOUNT_ID_HEADER);
                    headers.remove(USER_ID_HEADER);
                    headers.remove(USER_UUID_HEADER);
                    headers.remove(INTERNAL_TOKEN_HEADER);
                    headers.remove(USER_ROLE_HEADER);
                    if (identity != null) {
                        headers.set(ACCOUNT_ID_HEADER, identity.accountId());
                        headers.set(USER_ID_HEADER, identity.accountId());
                        headers.set(USER_UUID_HEADER, identity.accountId());
                        headers.set(USER_ROLE_HEADER, identity.role());
                    }
                    String accountId = identity == null ? null : identity.accountId();
                    String role = identity == null ? null : identity.role();
                    internalTokenSigner.sign(accountId, role)
                            .ifPresent(token -> headers.set(INTERNAL_TOKEN_HEADER, token));
                })
                .build();
        return exchange.mutate().request(request).build();
    }

    /**
     * 브라우저는 WebSocket 핸드셰이크에 Authorization 을 붙일 수 없어서, 토큰을 Sec-WebSocket-Protocol 로 보낸다.
     * 검증과 폐기 확인은 일반 요청과 같고, 연결은 토큰 만료 시각에 끊는다. admin·seller 규칙은 적용하지 않는다.
     * 토큰과 프로토콜 값은 로그에 남기지 않는다.
     */
    private Mono<Void> filterWebSocket(ServerWebExchange exchange, GatewayFilterChain chain) {
        ServerHttpRequest request = exchange.getRequest();
        if (!isAllowedOrigin(request.getHeaders().getOrigin())) {
            log.info("WebSocket 연결 거절: 허용되지 않은 Origin");
            return forbidden(exchange);
        }
        String token = websocketToken(request.getHeaders().getFirst(SEC_WEBSOCKET_PROTOCOL));
        if (token == null) {
            return unauthorized(exchange);
        }
        GatewayTokenCodec.AccessIdentity identity;
        try {
            identity = tokenCodec.parseAccessToken(token);
        } catch (GatewayTokenCodec.InvalidAccessTokenException exception) {
            return unauthorized(exchange);
        }
        Instant now = Instant.now();
        if (!identity.expiresAt().isAfter(now)) {
            return unauthorized(exchange);
        }
        Duration lifetime = Duration.between(now, identity.expiresAt());
        return revokedAccessTokenLookup.isRevoked(identity.tokenId())
                .onErrorResume(exception -> {
                    log.warn("폐기 목록 조회에 실패해 WebSocket 연결을 거절했습니다");
                    return Mono.just(true);
                })
                .flatMap(revoked -> {
                    if (Boolean.TRUE.equals(revoked)) {
                        return unauthorized(exchange);
                    }
                    log.info("WebSocket 연결 허용: sub={} role={} 만료까지 {}초",
                            identity.accountId(), identity.role(), lifetime.toSeconds());
                    ServerWebExchange forwarded = withWebSocketProtocol(withoutClientIdentity(exchange, identity));
                    return chain.filter(forwarded).takeUntilOther(Mono.delay(lifetime));
                });
    }

    private boolean isAllowedOrigin(String origin) {
        if (origin == null) {
            return false;
        }
        return webSocketProperties.getAllowedOrigins().stream()
                .filter(allowed -> allowed != null && !allowed.isBlank())
                .map(String::trim)
                .anyMatch(origin::equalsIgnoreCase);
    }

    /**
     * live-service 로 보낼 프로토콜은 STOMP 버전만 남긴다. 토큰은 업스트림에 넘기지 않는다.
     */
    private ServerWebExchange withWebSocketProtocol(ServerWebExchange exchange) {
        ServerHttpRequest request = exchange.getRequest().mutate()
                .headers(headers -> headers.set(SEC_WEBSOCKET_PROTOCOL, STOMP_PROTOCOL))
                .build();
        return exchange.mutate().request(request).build();
    }

    private static Mono<Void> unauthorized(ServerWebExchange exchange) {
        return GatewayErrorResponses.write(exchange, GatewayErrorCode.UNAUTHORIZED);
    }

    private static Mono<Void> notFound(ServerWebExchange exchange) {
        return GatewayErrorResponses.write(exchange, GatewayErrorCode.NOT_FOUND);
    }

    private static Mono<Void> forbidden(ServerWebExchange exchange) {
        return GatewayErrorResponses.write(exchange, GatewayErrorCode.FORBIDDEN);
    }
}
