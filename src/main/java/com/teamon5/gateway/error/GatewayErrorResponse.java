package com.teamon5.gateway.error;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

import com.fasterxml.jackson.annotation.JsonPropertyOrder;

/**
 * 서비스의 common-module ApiResponse 와 같은 모양의 에러 응답.
 * 게이트웨이는 Boot 3 WebFlux 라 common-web(Boot 4 Servlet)을 직접 쓰지 못해 필드만 맞춘다.
 */
@JsonPropertyOrder({"status", "code", "message", "data", "errors", "timestamp"})
public record GatewayErrorResponse(
        int status,
        String code,
        String message,
        Object data,
        List<Object> errors,
        Instant timestamp
) {

    public static GatewayErrorResponse of(GatewayErrorCode errorCode) {
        return new GatewayErrorResponse(errorCode.status().value(), errorCode.code(), errorCode.message(),
                null, null, Instant.now().truncatedTo(ChronoUnit.MILLIS));
    }
}
