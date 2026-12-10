package com.teamon5.gateway.error;

import java.nio.charset.StandardCharsets;

import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.web.server.ServerWebExchange;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;

import reactor.core.publisher.Mono;

/**
 * 게이트웨이 필터와 예외 핸들러가 같은 포맷으로 에러 응답을 쓰게 한다.
 */
public final class GatewayErrorResponses {

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper()
            .registerModule(new JavaTimeModule())
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);

    private GatewayErrorResponses() {
    }

    public static Mono<Void> write(ServerWebExchange exchange, GatewayErrorCode errorCode) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(errorCode.status());
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        byte[] body = toJson(GatewayErrorResponse.of(errorCode));
        return response.writeWith(Mono.just(response.bufferFactory().wrap(body)));
    }

    static byte[] toJson(GatewayErrorResponse errorResponse) {
        try {
            return OBJECT_MAPPER.writeValueAsBytes(errorResponse);
        } catch (JsonProcessingException e) {
            String fallback = "{\"status\":" + errorResponse.status() + ",\"code\":\"" + errorResponse.code()
                    + "\",\"message\":\"" + errorResponse.message() + "\"}";
            return fallback.getBytes(StandardCharsets.UTF_8);
        }
    }
}
