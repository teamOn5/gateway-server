package com.teamon5.gateway.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;

import org.springframework.stereotype.Component;

@Component
public class GatewayTokenCodec {

    private static final String ACCESS_TYPE = "access";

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
            return new AccessIdentity(accountId, tokenId);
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

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    public record AccessIdentity(String accountId, String tokenId) {
    }

    public static class InvalidAccessTokenException extends RuntimeException {
    }
}
