package com.teamon5.gateway.security;

import java.nio.charset.StandardCharsets;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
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

    private final GatewayTokenCodec tokenCodec;
    private final RevokedAccessTokenLookup revokedAccessTokenLookup;
    private final InternalTokenSigner internalTokenSigner;

    public AccessIdentityGatewayFilter(
            GatewayTokenCodec tokenCodec,
            RevokedAccessTokenLookup revokedAccessTokenLookup,
            InternalTokenSigner internalTokenSigner
    ) {
        this.tokenCodec = tokenCodec;
        this.revokedAccessTokenLookup = revokedAccessTokenLookup;
        this.internalTokenSigner = internalTokenSigner;
    }

    @Override
    public int getOrder() {
        return -100;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        ServerHttpRequest request = exchange.getRequest();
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
        String path = request.getURI().getPath();
        if (HttpMethod.OPTIONS.equals(request.getMethod()) || isPublicInfrastructure(path) || isAuthApi(path)) {
            return false;
        }
        if (isPublicCatalogGet(request)) {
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
        return path.startsWith("/api/") || isPublicInfrastructure(path);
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

    private static boolean isPublicCatalogGet(ServerHttpRequest request) {
        if (!HttpMethod.GET.equals(request.getMethod())) {
            return false;
        }
        String path = stripTrailingSlash(request.getURI().getPath());
        return "/api/v1/lives".equals(path)
                || "/api/v1/products".equals(path)
                || "/api/v1/shortforms".equals(path);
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

    private static Mono<Void> unauthorized(ServerWebExchange exchange) {
        return reject(exchange, HttpStatus.UNAUTHORIZED, "{\"code\":\"UNAUTHORIZED\",\"message\":\"인증이 필요합니다.\"}");
    }

    private static Mono<Void> notFound(ServerWebExchange exchange) {
        return reject(exchange, HttpStatus.NOT_FOUND, "{\"code\":\"NOT_FOUND\",\"message\":\"요청한 경로를 찾을 수 없습니다.\"}");
    }

    private static Mono<Void> forbidden(ServerWebExchange exchange) {
        return reject(exchange, HttpStatus.FORBIDDEN, "{\"code\":\"FORBIDDEN\",\"message\":\"접근 권한이 없습니다.\"}");
    }

    private static Mono<Void> reject(ServerWebExchange exchange, HttpStatus status, String json) {
        byte[] body = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponse().setStatusCode(status);
        exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(body)));
    }
}
