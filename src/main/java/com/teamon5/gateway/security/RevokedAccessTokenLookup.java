package com.teamon5.gateway.security;

import reactor.core.publisher.Mono;

public interface RevokedAccessTokenLookup {

    Mono<Boolean> isRevoked(String tokenId);
}
