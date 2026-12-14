package com.teamon5.gateway.config;

import java.util.List;
import java.util.Optional;

/**
 * teamOn5 Organization 전체 마이크로서비스의 springdoc api-docs 경로 카탈로그.
 */
public final class GatewayServiceCatalog {

    private GatewayServiceCatalog() {
    }

    public record ServiceDoc(String name, String serviceId, String apiDocsPath) {
    }

    public static List<ServiceDoc> apiDocs() {
        return List.of(
                new ServiceDoc("notification-service", "notification-service", "/api/notifications/v3/api-docs"),
                new ServiceDoc("order-service", "order-service", "/api/order/v3/api-docs"),
                new ServiceDoc("coupon-service", "coupon-service", "/api/coupon-service/v3/api-docs"),
                new ServiceDoc("auth-service", "user-auth-service", "/v3/api-docs"),
                new ServiceDoc("user-service", "user-profile-service", "/v3/api-docs"),
                new ServiceDoc("shop-service", "shop-service", "/api/shop/v3/api-docs"),
                new ServiceDoc("live-service", "live-service", "/api/live-service/v3/api-docs"),
                new ServiceDoc("shortform-service", "shortform-service", "/api/shortform/v3/api-docs"),
                new ServiceDoc("product-service", "product-service", "/api/product/v3/api-docs"),
                new ServiceDoc("utility-service", "utility-service", "/api/utility-service/v3/api-docs")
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
