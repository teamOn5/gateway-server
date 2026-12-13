package com.teamon5.gateway.error;

import java.net.ConnectException;
import java.net.UnknownHostException;
import java.util.concurrent.TimeoutException;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.web.reactive.error.ErrorWebExceptionHandler;
import org.springframework.core.annotation.Order;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.server.ServerWebExchange;

import io.netty.channel.ConnectTimeoutException;
import io.netty.handler.timeout.ReadTimeoutException;
import reactor.core.publisher.Mono;

/**
 * 게이트웨이에서 처리되지 못한 예외를 공통 에러 포맷으로 바꾼다.
 * Boot 기본 핸들러(DefaultErrorWebExceptionHandler, order -1)보다 먼저 동작하도록 -2 로 둔다.
 *
 * <ul>
 *   <li>라우트 없음 / 메서드 불일치 등 ResponseStatusException → 상태값 그대로</li>
 *   <li>서비스 인스턴스 없음(lb) → 503 (gateway NotFoundException 도 ResponseStatusException)</li>
 *   <li>서비스 연결 실패 → 503, 응답 시간 초과 → 504</li>
 *   <li>그 밖의 예외 → 500</li>
 * </ul>
 */
@Component
@Order(-2)
public class GatewayErrorWebExceptionHandler implements ErrorWebExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GatewayErrorWebExceptionHandler.class);

    @Override
    public Mono<Void> handle(ServerWebExchange exchange, Throwable ex) {
        if (exchange.getResponse().isCommitted()) {
            return Mono.error(ex);
        }
        GatewayErrorCode errorCode = resolve(ex);
        logError(exchange.getRequest(), errorCode, ex);
        return GatewayErrorResponses.write(exchange, errorCode);
    }

    static GatewayErrorCode resolve(Throwable ex) {
        if (ex instanceof ResponseStatusException responseStatusException) {
            return GatewayErrorCode.fromStatus(responseStatusException.getStatusCode().value());
        }
        Throwable cause = ex;
        while (cause != null) {
            if (cause instanceof TimeoutException || cause instanceof ReadTimeoutException) {
                return GatewayErrorCode.GATEWAY_TIMEOUT;
            }
            if (cause instanceof ConnectException
                    || cause instanceof ConnectTimeoutException
                    || cause instanceof UnknownHostException) {
                return GatewayErrorCode.SERVICE_UNAVAILABLE;
            }
            cause = cause.getCause();
        }
        return GatewayErrorCode.INTERNAL_SERVER_ERROR;
    }

    private static void logError(ServerHttpRequest request, GatewayErrorCode errorCode, Throwable ex) {
        if (errorCode.status().is5xxServerError()) {
            log.error("[{}] {} {}", errorCode.code(), request.getMethod(), request.getURI().getPath(), ex);
        } else {
            log.warn("[{}] {} {} - {}", errorCode.code(), request.getMethod(), request.getURI().getPath(),
                    ex.getMessage());
        }
    }
}
