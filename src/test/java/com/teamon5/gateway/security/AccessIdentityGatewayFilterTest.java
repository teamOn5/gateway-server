package com.teamon5.gateway.security;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Date;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

class AccessIdentityGatewayFilterTest {

    private static final String ACCESS_SECRET = "test-only-jwt-secret-key-at-least-32-bytes-long";
    private static final String INTERNAL_SECRET = "test-only-internal-token-secret-32-bytes-long";
    private static final Instant NOW = Instant.parse("2026-12-07T00:00:00Z");
    private static final String ALLOWED_ORIGIN = "https://live.example.test";

    private final GatewayTokenCodec codec = codec();

    @Test
    void authPathDropsClientAccountId() {
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/v1/auth/login")
                        .header(AccessIdentityGatewayFilter.ACCOUNT_ID_HEADER, "forged-account")
                        .header(AccessIdentityGatewayFilter.INTERNAL_TOKEN_HEADER, "forged-token")
                        .build());

        filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        HttpHeaders headers = forwarded.get().getRequest().getHeaders();
        assertThat(headers.getFirst(AccessIdentityGatewayFilter.ACCOUNT_ID_HEADER)).isNull();
        assertThat(headers.getFirst(AccessIdentityGatewayFilter.INTERNAL_TOKEN_HEADER)).isNull();
        assertThat(exchange.getResponse().getStatusCode()).isNull();
    }

    @Test
    void missingTokenOnProfileIsUnauthorized() {
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/v1/profiles/me")
                        .header(AccessIdentityGatewayFilter.ACCOUNT_ID_HEADER, "forged-account")
                        .build());

        filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        assertThat(forwarded.get()).isNull();
        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void validTokenReplacesClientAccountId() {
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        String accountId = "account-uuid";
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/v1/profiles/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken(accountId, "access"))
                        .header(AccessIdentityGatewayFilter.ACCOUNT_ID_HEADER, "forged-account")
                        .header(AccessIdentityGatewayFilter.USER_ID_HEADER, "forged-user")
                        .build());

        filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        HttpHeaders headers = forwarded.get().getRequest().getHeaders();
        assertThat(headers.getFirst(AccessIdentityGatewayFilter.ACCOUNT_ID_HEADER)).isEqualTo(accountId);
        assertThat(headers.getFirst(AccessIdentityGatewayFilter.USER_ID_HEADER)).isEqualTo(accountId);
        assertThat(headers.getFirst(AccessIdentityGatewayFilter.USER_UUID_HEADER)).isEqualTo(accountId);
        assertThat(codec.parseAccessToken(accessToken(accountId, "access")).accountId()).isEqualTo(accountId);
    }

    @Test
    void revokedTokenIsUnauthorized() {
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.patch("/api/v1/profiles/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken("account-uuid", "access"))
                        .build());

        filter(tokenId -> Mono.just(true)).filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        assertThat(forwarded.get()).isNull();
        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void refreshTokenTypeIsUnauthorized() {
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/v1/orders")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken("account-uuid", "refresh"))
                        .build());

        filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        assertThat(forwarded.get()).isNull();
        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void publicCatalogGetDropsClientAccountId() {
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/v1/lives")
                        .header(AccessIdentityGatewayFilter.ACCOUNT_ID_HEADER, "forged-account")
                        .build());

        filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        assertThat(forwarded.get().getRequest().getHeaders().getFirst(AccessIdentityGatewayFilter.ACCOUNT_ID_HEADER)).isNull();
        assertThat(forwarded.get().getRequest().getHeaders().getFirst(AccessIdentityGatewayFilter.USER_ID_HEADER)).isNull();
        assertThat(exchange.getResponse().getStatusCode()).isNull();
    }

    @Test
    void publicCatalogUsesAccessTokenWhenPresent() {
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        String accountId = "account-uuid";
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/v1/lives")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken(accountId, "access"))
                        .header(AccessIdentityGatewayFilter.USER_ID_HEADER, "forged-user")
                        .build());

        filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        assertThat(forwarded.get().getRequest().getHeaders().getFirst(AccessIdentityGatewayFilter.USER_ID_HEADER)).isEqualTo(accountId);
        assertThat(exchange.getResponse().getStatusCode()).isNull();
    }

    @Test
    void liveMediaGetIsPublicWithoutToken() {
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/v1/lives/media/" + UUID.randomUUID()).build());

        filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        assertThat(forwarded.get()).isNotNull();
        assertThat(exchange.getResponse().getStatusCode()).isNull();
    }

    @Test
    void liveMediaWriteRequiresToken() {
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/v1/lives/media/" + UUID.randomUUID()).build());

        filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        assertThat(forwarded.get()).isNull();
        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void productMediaGetIsPublicWithoutToken() {
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/v1/products/media/" + UUID.randomUUID()).build());

        filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        assertThat(forwarded.get()).isNotNull();
        assertThat(exchange.getResponse().getStatusCode()).isNull();
    }

    @Test
    void productMediaWriteRequiresToken() {
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/v1/products/media/" + UUID.randomUUID()).build());

        filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        assertThat(forwarded.get()).isNull();
        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void catalogWriteRequiresToken() {
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        MockServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.post("/api/v1/products").build());

        filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        assertThat(forwarded.get()).isNull();
        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void validTokenForwardsRoleAndDropsClientRole() {
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/v1/orders")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken("account-uuid", "access", "SELLER"))
                        .header(AccessIdentityGatewayFilter.USER_ROLE_HEADER, "MANAGER")
                        .build());

        filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        assertThat(forwarded.get().getRequest().getHeaders().get(AccessIdentityGatewayFilter.USER_ROLE_HEADER))
                .containsExactly("SELLER");
    }

    @Test
    void tokenWithoutRoleIsForwardedAsMember() {
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/v1/orders")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken("account-uuid", "access", null))
                        .build());

        filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        assertThat(forwarded.get().getRequest().getHeaders().getFirst(AccessIdentityGatewayFilter.USER_ROLE_HEADER))
                .isEqualTo("MEMBER");
    }

    @Test
    void unknownRoleIsForwardedAsMember() {
        assertThat(codec.parseAccessToken(accessToken("account-uuid", "access", "ROOT")).role()).isEqualTo("MEMBER");
        assertThat(codec.parseAccessToken(accessToken("account-uuid", "access", "seller")).role()).isEqualTo("SELLER");
    }

    @Test
    void publicPathWithoutTokenDropsClientRole() {
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/v1/auth/login")
                        .header(AccessIdentityGatewayFilter.USER_ROLE_HEADER, "MANAGER")
                        .build());

        filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        assertThat(forwarded.get().getRequest().getHeaders().getFirst(AccessIdentityGatewayFilter.USER_ROLE_HEADER)).isNull();
    }

    @Test
    void adminApiRejectsNonManager() {
        for (String role : new String[] {"MEMBER", "SELLER", null}) {
            AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
            MockServerWebExchange exchange = MockServerWebExchange.from(
                    MockServerHttpRequest.get("/api/v1/admin/categories")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken("account-uuid", "access", role))
                            .header(AccessIdentityGatewayFilter.USER_ROLE_HEADER, "MANAGER")
                            .build());

            filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
                forwarded.set(next);
                return Mono.empty();
            }).block();

            assertThat(forwarded.get()).isNull();
            assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        }
    }

    @Test
    void adminApiAllowsManager() {
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/v1/admin/notifications")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken("manager-uuid", "access", "MANAGER"))
                        .build());

        filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        assertThat(forwarded.get().getRequest().getHeaders().getFirst(AccessIdentityGatewayFilter.USER_ROLE_HEADER))
                .isEqualTo("MANAGER");
        assertThat(exchange.getResponse().getStatusCode()).isNull();
    }

    @Test
    void sellerApiRejectsMember() {
        for (String role : new String[] {"MEMBER", null, "UNKNOWN"}) {
            for (String path : new String[] {
                    "/api/v1/seller/shops/shop-1/orders",
                    "/api/v1/seller/shops/shop-1/lives/live-1",
                    "/api/v1/seller/shop/shop-1",
                    "/api/v1/seller"}) {
                AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
                MockServerWebExchange exchange = MockServerWebExchange.from(
                        MockServerHttpRequest.post(path)
                                .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken("account-uuid", "access", role))
                                .header(AccessIdentityGatewayFilter.USER_ROLE_HEADER, "SELLER")
                                .build());

                filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
                    forwarded.set(next);
                    return Mono.empty();
                }).block();

                assertThat(forwarded.get()).as(role + " " + path).isNull();
                assertThat(exchange.getResponse().getStatusCode()).as(role + " " + path).isEqualTo(HttpStatus.FORBIDDEN);
            }
        }
    }

    @Test
    void sellerApiAllowsSellerAndManager() {
        for (String role : new String[] {"SELLER", "MANAGER", "seller"}) {
            AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
            MockServerWebExchange exchange = MockServerWebExchange.from(
                    MockServerHttpRequest.get("/api/v1/seller/shops/shop-1/orders/")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken("seller-uuid", "access", role))
                            .build());

            filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
                forwarded.set(next);
                return Mono.empty();
            }).block();

            assertThat(forwarded.get()).as(role).isNotNull();
            assertThat(forwarded.get().getRequest().getHeaders().getFirst(AccessIdentityGatewayFilter.USER_ROLE_HEADER))
                    .isEqualTo(role.toUpperCase());
            assertThat(exchange.getResponse().getStatusCode()).isNull();
        }
    }

    @Test
    void sellerApiWithoutTokenIsUnauthorized() {
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/v1/seller/shops/shop-1/orders").build());

        filter(tokenId -> Mono.just(false)).filter(exchange, next -> Mono.empty()).block();

        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void sellerLookingPathsOutsidePrefixAreNotRoleChecked() {
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/v1/sellers-guide")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken("member-uuid", "access", "MEMBER"))
                        .build());
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();

        filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        assertThat(forwarded.get()).isNotNull();
    }

    @Test
    void adminApiWithoutTokenIsUnauthorized() {
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/v1/admin/categories").build());

        filter(tokenId -> Mono.just(false)).filter(exchange, next -> Mono.empty()).block();

        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void nonApiRoutePathIsNotFoundEvenWithValidToken() {
        for (String path : new String[] {
                "/coupon-service/internal/v1/coupons/shops/1",
                "/coupon-service/api/v1/admin/coupons",
                "/coupon-service/api/v1/test/coupons"}) {
            AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
            MockServerWebExchange exchange = MockServerWebExchange.from(
                    MockServerHttpRequest.get(path)
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken("account-1", "access", "MANAGER"))
                            .build());

            filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
                forwarded.set(next);
                return Mono.empty();
            }).block();

            assertThat(forwarded.get()).as(path).isNull();
            assertThat(exchange.getResponse().getStatusCode()).as(path).isEqualTo(HttpStatus.NOT_FOUND);
        }
    }

    @Test
    void publicInfrastructurePathStillPasses() {
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/actuator/health").build());

        filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        assertThat(forwarded.get()).isNotNull();
        assertThat(exchange.getResponse().getStatusCode()).isNull();
    }

    @Test
    void validTokenAddsSignedInternalTokenAndReplacesForgedOne() throws Exception {
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/api/v1/orders")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken("account-uuid", "access", "SELLER"))
                        .header(AccessIdentityGatewayFilter.INTERNAL_TOKEN_HEADER, "forged-token")
                        .build());

        signingFilter().filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        HttpHeaders headers = forwarded.get().getRequest().getHeaders();
        assertThat(headers.get(AccessIdentityGatewayFilter.INTERNAL_TOKEN_HEADER))
                .containsExactly(expectedToken("account-uuid", "SELLER"));
    }

    @Test
    void publicRequestGetsInternalTokenWithEmptyIdentity() throws Exception {
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.post("/api/v1/auth/login")
                        .header(AccessIdentityGatewayFilter.INTERNAL_TOKEN_HEADER, "forged-token")
                        .build());

        signingFilter().filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        assertThat(forwarded.get().getRequest().getHeaders().get(AccessIdentityGatewayFilter.INTERNAL_TOKEN_HEADER))
                .containsExactly(expectedToken("", ""));
    }

    @Test
    void signatureChangesWhenIdentityChanges() {
        InternalTokenSigner signer = new InternalTokenSigner(INTERNAL_SECRET, fixedClock());

        assertThat(signer.sign("account-uuid", "MEMBER")).isNotEqualTo(signer.sign("account-uuid", "MANAGER"));
        assertThat(signer.sign("account-uuid", "MEMBER")).isNotEqualTo(signer.sign("other-uuid", "MEMBER"));
    }

    @Test
    void shortInternalSecretFailsAtStartup() {
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> new InternalTokenSigner("too-short", fixedClock()))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void websocketPassesWithTokenInProtocolAndSendsOnlyStompUpstream() {
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/ws")
                        .header("Origin", ALLOWED_ORIGIN)
                        .header("Sec-WebSocket-Protocol", "v12.stomp, " + accessToken("account-uuid", "access"))
                        .header(AccessIdentityGatewayFilter.ACCOUNT_ID_HEADER, "forged-account")
                        .build());

        filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        HttpHeaders headers = forwarded.get().getRequest().getHeaders();
        assertThat(headers.get("Sec-WebSocket-Protocol")).containsExactly("v12.stomp");
        assertThat(headers.getFirst(AccessIdentityGatewayFilter.ACCOUNT_ID_HEADER)).isEqualTo("account-uuid");
        assertThat(exchange.getResponse().getStatusCode()).isNull();
    }

    @Test
    void websocketWithoutTokenIsUnauthorized() {
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/ws")
                        .header("Origin", ALLOWED_ORIGIN)
                        .header("Sec-WebSocket-Protocol", "v12.stomp")
                        .build());

        filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        assertThat(forwarded.get()).isNull();
        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void websocketRevokedTokenIsUnauthorized() {
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/ws")
                        .header("Origin", ALLOWED_ORIGIN)
                        .header("Sec-WebSocket-Protocol", "v12.stomp, " + accessToken("account-uuid", "access"))
                        .build());

        filter(tokenId -> Mono.just(true)).filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        assertThat(forwarded.get()).isNull();
        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void websocketExpiredTokenIsUnauthorized() {
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/ws")
                        .header("Origin", ALLOWED_ORIGIN)
                        .header("Sec-WebSocket-Protocol", "v12.stomp, " + expiredAccessToken("account-uuid"))
                        .build());

        filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        assertThat(forwarded.get()).isNull();
        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void websocketFromUnlistedOriginIsForbidden() {
        for (String origin : new String[] {"https://evil.example.test", null}) {
            AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
            MockServerWebExchange exchange = MockServerWebExchange.from(
                    origin == null
                            ? MockServerHttpRequest.get("/ws").header("Sec-WebSocket-Protocol", "v12.stomp, " + accessToken("account-uuid", "access")).build()
                            : MockServerHttpRequest.get("/ws").header("Origin", origin).header("Sec-WebSocket-Protocol", "v12.stomp, " + accessToken("account-uuid", "access")).build());

            filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
                forwarded.set(next);
                return Mono.empty();
            }).block();

            assertThat(forwarded.get()).as(String.valueOf(origin)).isNull();
            assertThat(exchange.getResponse().getStatusCode()).as(String.valueOf(origin)).isEqualTo(HttpStatus.FORBIDDEN);
        }
    }

    @Test
    void websocketIgnoresAdminAndSellerRules() {
        AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
        MockServerWebExchange exchange = MockServerWebExchange.from(
                MockServerHttpRequest.get("/ws")
                        .header("Origin", ALLOWED_ORIGIN)
                        .header("Sec-WebSocket-Protocol", "v12.stomp, " + accessToken("member-uuid", "access", "MEMBER"))
                        .build());

        filter(tokenId -> Mono.just(false)).filter(exchange, next -> {
            forwarded.set(next);
            return Mono.empty();
        }).block();

        assertThat(forwarded.get()).isNotNull();
        assertThat(exchange.getResponse().getStatusCode()).isNull();
    }

    @Test
    void websocketProtocolValueParsing() {
        assertThat(AccessIdentityGatewayFilter.websocketToken("v12.stomp, abc.def")).isEqualTo("abc.def");
        assertThat(AccessIdentityGatewayFilter.websocketToken("abc.def,v12.stomp")).isEqualTo("abc.def");
        assertThat(AccessIdentityGatewayFilter.websocketToken("v12.stomp")).isNull();
        assertThat(AccessIdentityGatewayFilter.websocketToken(null)).isNull();
    }

    private static GatewayWebSocketProperties wsProperties() {
        GatewayWebSocketProperties properties = new GatewayWebSocketProperties();
        properties.setAllowedOrigins(java.util.List.of(ALLOWED_ORIGIN));
        return properties;
    }

    private static String expiredAccessToken(String accountId) {
        SecretKey key = Keys.hmacShaKeyFor(ACCESS_SECRET.getBytes(StandardCharsets.UTF_8));
        Date issued = new Date(System.currentTimeMillis() - 7_200_000);
        return Jwts.builder()
                .id(UUID.randomUUID().toString())
                .subject(accountId)
                .claim("type", "access")
                .issuedAt(issued)
                .expiration(new Date(issued.getTime() + 3_600_000))
                .signWith(key)
                .compact();
    }

    private AccessIdentityGatewayFilter filter(RevokedAccessTokenLookup lookup) {        // 서명 키가 없으면 X-Internal-Token 을 넣지 않는다. 기존 테스트는 이 상태에서 위조 헤더 제거만 본다.
        return new AccessIdentityGatewayFilter(codec, lookup, new InternalTokenSigner(null, fixedClock()), wsProperties());
    }

    private AccessIdentityGatewayFilter signingFilter() {
        return new AccessIdentityGatewayFilter(
                codec, tokenId -> Mono.just(false), new InternalTokenSigner(INTERNAL_SECRET, fixedClock()), wsProperties());
    }

    private static Clock fixedClock() {
        return Clock.fixed(NOW, ZoneOffset.UTC);
    }

    /** 서비스가 쓸 검증 방식을 그대로 따라 기대값을 만든다. */
    private static String expectedToken(String accountId, String role) throws Exception {
        long issuedAt = NOW.getEpochSecond();
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(INTERNAL_SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        byte[] digest = mac.doFinal(("v1\n" + issuedAt + "\n" + accountId + "\n" + role).getBytes(StandardCharsets.UTF_8));
        return "v1." + issuedAt + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    }

    private static GatewayTokenCodec codec() {
        GatewayAuthProperties properties = new GatewayAuthProperties();
        properties.setJwtSecret(ACCESS_SECRET);
        return new GatewayTokenCodec(properties);
    }

    private static String accessToken(String accountId, String type) {
        return accessToken(accountId, type, null);
    }

    private static String accessToken(String accountId, String type, String role) {
        SecretKey key = Keys.hmacShaKeyFor(ACCESS_SECRET.getBytes(StandardCharsets.UTF_8));
        Date now = new Date();
        var builder = Jwts.builder()
                .id(UUID.randomUUID().toString())
                .subject(accountId)
                .claim("type", type);
        if (role != null) {
            builder.claim("role", role);
        }
        return builder
                .issuedAt(now)
                .expiration(new Date(now.getTime() + 3_600_000))
                .signWith(key)
                .compact();
    }
}
