package com.teamon5.gateway.error;

import org.springframework.http.HttpStatus;

/**
 * 게이트웨이가 직접 내려주는 에러 코드.
 * 서비스와 겹치는 공통 오류는 common-module CommonErrorCode 와 같은 코드를 쓰고,
 * 게이트웨이에서만 생기는 라우팅·연결 오류는 GATEWAY 접두사를 쓴다.
 */
public enum GatewayErrorCode {

    INVALID_INPUT(HttpStatus.BAD_REQUEST, "COMMON4000", "입력값이 올바르지 않습니다."),
    UNAUTHORIZED(HttpStatus.UNAUTHORIZED, "COMMON4010", "로그인이 필요합니다."),
    FORBIDDEN(HttpStatus.FORBIDDEN, "COMMON4030", "접근 권한이 없습니다."),
    NOT_FOUND(HttpStatus.NOT_FOUND, "COMMON4040", "요청한 정보를 찾을 수 없습니다."),
    METHOD_NOT_ALLOWED(HttpStatus.METHOD_NOT_ALLOWED, "COMMON4050", "지원하지 않는 요청 방식입니다."),
    PAYLOAD_TOO_LARGE(HttpStatus.PAYLOAD_TOO_LARGE, "GATEWAY4130", "요청 크기가 너무 큽니다."),
    UNSUPPORTED_MEDIA_TYPE(HttpStatus.UNSUPPORTED_MEDIA_TYPE, "GATEWAY4150", "지원하지 않는 요청 형식입니다."),
    TOO_MANY_REQUESTS(HttpStatus.TOO_MANY_REQUESTS, "GATEWAY4290", "요청이 너무 많습니다. 잠시 후 다시 시도해 주세요."),
    INTERNAL_SERVER_ERROR(HttpStatus.INTERNAL_SERVER_ERROR, "COMMON5000", "서버 내부 오류가 발생했습니다. 잠시 후 다시 시도해 주세요."),
    BAD_GATEWAY(HttpStatus.BAD_GATEWAY, "GATEWAY5020", "서비스 응답을 처리하지 못했습니다. 잠시 후 다시 시도해 주세요."),
    SERVICE_UNAVAILABLE(HttpStatus.SERVICE_UNAVAILABLE, "GATEWAY5030", "서비스를 일시적으로 사용할 수 없습니다. 잠시 후 다시 시도해 주세요."),
    GATEWAY_TIMEOUT(HttpStatus.GATEWAY_TIMEOUT, "GATEWAY5040", "서비스 응답이 지연되고 있습니다. 잠시 후 다시 시도해 주세요.");

    private final HttpStatus status;
    private final String code;
    private final String message;

    GatewayErrorCode(HttpStatus status, String code, String message) {
        this.status = status;
        this.code = code;
        this.message = message;
    }

    public HttpStatus status() {
        return status;
    }

    public String code() {
        return code;
    }

    public String message() {
        return message;
    }

    /**
     * 상태값에 맞는 코드를 고른다. 정의되지 않은 4xx 는 INVALID_INPUT, 5xx 는 INTERNAL_SERVER_ERROR 로 묶는다.
     */
    public static GatewayErrorCode fromStatus(int status) {
        for (GatewayErrorCode errorCode : values()) {
            if (errorCode.status.value() == status) {
                return errorCode;
            }
        }
        return status >= 400 && status < 500 ? INVALID_INPUT : INTERNAL_SERVER_ERROR;
    }
}
