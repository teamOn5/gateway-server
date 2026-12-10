package com.teamon5.gateway.error;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.ConnectException;
import java.util.concurrent.TimeoutException;

import org.junit.jupiter.api.Test;
import org.springframework.cloud.gateway.support.NotFoundException;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.ResponseStatusException;

class GatewayErrorWebExceptionHandlerTest {

    private final GatewayErrorWebExceptionHandler handler = new GatewayErrorWebExceptionHandler();

    @Test
    void 라우트가_없으면_공통_포맷의_404를_돌려준다() {
        MockServerWebExchange exchange = exchange();

        handler.handle(exchange, new ResponseStatusException(HttpStatus.NOT_FOUND)).block();

        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
        assertThat(exchange.getResponse().getHeaders().getContentType()).isEqualTo(MediaType.APPLICATION_JSON);
        assertThat(exchange.getResponse().getBodyAsString().block())
                .contains("\"status\":404")
                .contains("\"code\":\"COMMON4040\"")
                .contains("\"data\":null")
                .contains("\"timestamp\":\"");
    }

    @Test
    void 서비스_인스턴스가_없으면_503() {
        assertThat(GatewayErrorWebExceptionHandler.resolve(NotFoundException.create(false, "no instance")))
                .isEqualTo(GatewayErrorCode.SERVICE_UNAVAILABLE);
    }

    @Test
    void 서비스_연결에_실패하면_503() {
        RuntimeException wrapped = new RuntimeException(new ConnectException("Connection refused"));

        assertThat(GatewayErrorWebExceptionHandler.resolve(wrapped)).isEqualTo(GatewayErrorCode.SERVICE_UNAVAILABLE);
    }

    @Test
    void 응답_시간이_초과되면_504() {
        assertThat(GatewayErrorWebExceptionHandler.resolve(new TimeoutException()))
                .isEqualTo(GatewayErrorCode.GATEWAY_TIMEOUT);
        assertThat(GatewayErrorWebExceptionHandler.resolve(new ResponseStatusException(HttpStatus.GATEWAY_TIMEOUT)))
                .isEqualTo(GatewayErrorCode.GATEWAY_TIMEOUT);
    }

    @Test
    void 정의되지_않은_상태값은_계열별_기본_코드로_묶는다() {
        assertThat(GatewayErrorWebExceptionHandler.resolve(new ResponseStatusException(HttpStatus.CONFLICT)))
                .isEqualTo(GatewayErrorCode.INVALID_INPUT);
        assertThat(GatewayErrorWebExceptionHandler.resolve(new IllegalStateException("boom")))
                .isEqualTo(GatewayErrorCode.INTERNAL_SERVER_ERROR);
    }

    @Test
    void 이미_응답이_시작됐으면_예외를_그대로_넘긴다() {
        MockServerWebExchange exchange = exchange();
        exchange.getResponse().setComplete().block();
        IllegalStateException ex = new IllegalStateException("boom");

        assertThatThrownBy(() -> handler.handle(exchange, ex).block()).isSameAs(ex);
    }

    private static MockServerWebExchange exchange() {
        return MockServerWebExchange.from(MockServerHttpRequest.get("/api/v1/unknown"));
    }
}
