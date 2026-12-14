package com.teamon5.gateway.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Locale;
import java.util.Set;

import org.springframework.stereotype.Component;

@Component
public class GatewayTokenCodec {

    private static final String ACCESS_TYPE = "access";
    private static final String ROLE_CLAIM = "role";
    public static final String DEFAULT_ROLE = "MEMBER";
    public static final String SELLER_ROLE = "SELLER";
    public static final String MANAGER_ROLE = "MANAGER";
    private static final Set<String> KNOWN_ROLES = Set.of(DEFAULT_ROLE, SELLER_ROLE, MANAGER_ROLE);

    private final SecretKey accessKey;

    public GatewayTokenCodec(GatewayAuthProperties properties) {
        this.accessKey = hmac(properties.getJwtSecret());
    }

    public AccessIdentity parseAccessToken(String token) {
        try {
            Claims claims = Jwts.parser().verifyWith(accessKey).build().parseSignedClaims(token).getPayload();
            String accountId = claims.getSubject();
            String type = claims.get("type", String.class);
            String tokenId = claims.getId();
            if (!ACCESS_TYPE.equals(type) || isBlank(accountId) || isBlank(tokenId) || claims.getExpiration() == null) {
                throw new InvalidAccessTokenException();
            }
            return new AccessIdentity(accountId, tokenId, role(claims.get(ROLE_CLAIM)), claims.getExpiration().toInstant());
        } catch (JwtException | IllegalArgumentException exception) {
            throw new InvalidAccessTokenException();
        }
    }

    private static SecretKey hmac(String secret) {
        if (secret == null || secret.getBytes(StandardCharsets.UTF_8).length < 32) {
            throw new IllegalStateException("JWT_SECRET 는 HS256용으로 32바이트 이상이어야 합니다.");
        }
        return Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * role claim 이 없거나(이전 토큰) 모르는 값이면 가장 낮은 권한인 MEMBER 로 본다.
     */
    private static String role(Object claim) {
        if (!(claim instanceof String value) || value.isBlank()) {
            return DEFAULT_ROLE;
        }
        String normalized = value.trim().toUpperCase(Locale.ROOT);
        return KNOWN_ROLES.contains(normalized) ? normalized : DEFAULT_ROLE;
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    public record AccessIdentity(String accountId, String tokenId, String role, Instant expiresAt) {

        public boolean isManager() {
            return MANAGER_ROLE.equals(role);
        }

        public boolean isSellerOrManager() {
            return SELLER_ROLE.equals(role) || isManager();
        }
    }

    public static class InvalidAccessTokenException extends RuntimeException {
    }
}
