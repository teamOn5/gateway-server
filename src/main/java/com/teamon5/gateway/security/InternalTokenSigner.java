package com.teamon5.gateway.security;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Clock;
import java.util.Base64;
import java.util.Optional;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * 라우트 요청에 붙일 X-Internal-Token 을 만든다. 서비스는 이 값으로 요청이 gateway 를 거쳤는지 확인한다.
 *
 * <pre>
 * X-Internal-Token: v1.{issuedAt}.{signature}
 *   issuedAt  = 발급 시각, epoch 초
 *   signature = base64url(무패딩) HMAC-SHA256(secret, "v1\n" + issuedAt + "\n" + accountId + "\n" + role)
 *   accountId = X-Account-Id 헤더 값, 비로그인 요청은 빈 문자열
 *   role      = X-User-Role 헤더 값, 비로그인 요청은 빈 문자열
 * </pre>
 *
 * 서비스 검증: 같은 secret 으로 서명을 다시 계산해 상수 시간 비교하고, issuedAt 이 지금 ±60초 안인지 본다.
 */
@Component
public class InternalTokenSigner {

    static final String VERSION = "v1";
    static final int MIN_SECRET_BYTES = 32;
    private static final String ALGORITHM = "HmacSHA256";
    private static final Logger log = LoggerFactory.getLogger(InternalTokenSigner.class);

    private final SecretKeySpec key;
    private final Clock clock;

    @Autowired
    public InternalTokenSigner(GatewayAuthProperties properties) {
        this(properties.getInternalTokenSecret(), Clock.systemUTC());
    }

    InternalTokenSigner(String secret, Clock clock) {
        this.clock = clock;
        if (secret == null || secret.isBlank()) {
            // 서비스 검증을 붙이기 전 단계라 비어 있어도 기동한다. 이때는 헤더를 넣지 않는다.
            log.warn("gateway.auth.internal-token-secret 이 비어 있어 X-Internal-Token 을 넣지 않습니다");
            this.key = null;
            return;
        }
        byte[] bytes = secret.getBytes(StandardCharsets.UTF_8);
        if (bytes.length < MIN_SECRET_BYTES) {
            throw new IllegalStateException("gateway.auth.internal-token-secret must be at least 32 bytes");
        }
        this.key = new SecretKeySpec(bytes, ALGORITHM);
    }

    public Optional<String> sign(String accountId, String role) {
        if (key == null) {
            return Optional.empty();
        }
        long issuedAt = clock.instant().getEpochSecond();
        return Optional.of(VERSION + "." + issuedAt + "." + signature(issuedAt, accountId, role));
    }

    String signature(long issuedAt, String accountId, String role) {
        String payload = VERSION + "\n" + issuedAt + "\n" + nullToEmpty(accountId) + "\n" + nullToEmpty(role);
        try {
            Mac mac = Mac.getInstance(ALGORITHM);
            mac.init(key);
            byte[] digest = mac.doFinal(payload.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("internal token signing failed", exception);
        }
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value;
    }
}
