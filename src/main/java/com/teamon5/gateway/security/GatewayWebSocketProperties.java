package com.teamon5.gateway.security;

import java.util.ArrayList;
import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * /ws 핸드셰이크에서 허용할 Origin 목록. 비어 있으면 모든 WebSocket 연결을 403 으로 거절한다.
 */
@Component
@ConfigurationProperties(prefix = "gateway.websocket")
public class GatewayWebSocketProperties {

    private List<String> allowedOrigins = new ArrayList<>();

    public List<String> getAllowedOrigins() {
        return allowedOrigins;
    }

    public void setAllowedOrigins(List<String> allowedOrigins) {
        this.allowedOrigins = allowedOrigins == null ? new ArrayList<>() : allowedOrigins;
    }
}