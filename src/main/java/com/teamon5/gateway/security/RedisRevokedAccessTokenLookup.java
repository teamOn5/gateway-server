package com.teamon5.gateway.security;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

@Component
@ConditionalOnProperty(prefix = "gateway.auth", name = "revocation", havingValue = "redis", matchIfMissing = true)
public class RedisRevokedAccessTokenLookup implements RevokedAccessTokenLookup {

    static final String KEY_PREFIX = "auth:revoked:";

    private final ReactiveStringRedisTemplate redis;

    public RedisRevokedAccessTokenLookup(ReactiveStringRedisTemplate redis) {
        this.redis = redis;
    }

    @Override
    public Mono<Boolean> isRevoked(String tokenId) {
        if (tokenId == null || tokenId.isBlank()) {
            return Mono.just(true);
        }
        return redis.hasKey(KEY_PREFIX + tokenId);
    }
}
