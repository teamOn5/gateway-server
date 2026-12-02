package com.teamon5.gateway.config;

import java.util.List;
import java.util.Optional;

/**
 * springdoc api-docs 경로가 있는 서비스만 통합 문서에 올린다.
 * shop 은 application.yaml 에 경로가 있으나 springdoc 의존성이 없어 목록에서 뺀다.
 */
public final class GatewayServiceCatalog {

    private GatewayServiceCatalog() {
    }

    public record ServiceDoc(String name, String serviceId, String apiDocsPath) {
    }

    public static List<ServiceDoc> apiDocs() {
        return List.of(
                new ServiceDoc("auth-service", "user-auth-service", "/v3/api-docs"),
                new ServiceDoc("user-service", "user-profile-service", "/v3/api-docs"),
                new ServiceDoc("live-service", "live-service", "/api/live-service/v3/api-docs"),
                new ServiceDoc("notification-service", "notification-service", "/api/notifications/v3/api-docs"),
                new ServiceDoc("order-service", "order-service", "/api/order/v3/api-docs"),
                new ServiceDoc("product-service", "product-service", "/api/product/v3/api-docs"),
                new ServiceDoc("shortform-service", "shortform-service", "/api/shortform/v3/api-docs")
        );
    }

    public static Optional<ServiceDoc> find(String serviceId) {
        if (serviceId == null) {
            return Optional.empty();
        }
        return apiDocs().stream()
                .filter(doc -> doc.serviceId().equalsIgnoreCase(serviceId))
                .findFirst();
    }
}
