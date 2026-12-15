package com.teamon5.gateway.route;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.http.server.PathContainer;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;
import org.yaml.snakeyaml.Yaml;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * src/main/resources/application.yml 의 라우트를 선언 순서대로 맞춰 보고, 각 서비스의 실제 API 경로가 어느 서비스로 가는지 확인한다.
 * 테스트 리소스에도 application.yml 이 있어 클래스패스가 아니라 파일 경로로 읽는다.
 */
class GatewayRouteTableTest {

    private static final List<Route> ROUTES = loadRoutes();

    @ParameterizedTest(name = "{0} -> {1}")
    @CsvSource({
            "/api/v1/auth/login, auth-service",
            "/api/v1/profiles/me, user-profile-service",
            "/api/v1/lives, live-service",
            "/ws, live-service-ws",
            "/api/v1/lives/l1/viewer-sessions/me/heartbeat, live-service",
            "/api/v1/media/upload-url, live-service",
            "/api/v1/seller/lives/l1/start, live-service",
            "/api/v1/seller/shops/s1/lives, live-service",
            "/api/v1/seller/shops/s1/lives/l1/coupons/c1, live-service",
            "/api/v1/test/lives/l1/images, live-service",
            "/api/v1/test/media/m1/download-url, live-service",
            "/api/v1/notifications, notification-service",
            "/api/v1/notifications/read-all, notification-service",
            "/api/v1/notification-settings, notification-service",
            "/api/v1/notification-tokens/t1/activate, notification-service",
            "/api/v1/admin/notifications/templates, notification-service",
            "/api/v1/orders, order-service",
            "/api/v1/payments/orders/o1, order-service",
            "/api/v1/seller/shops/s1/orders, order-service",
            "/api/v1/seller/shops/s1/orders/os1/delivery, order-service",
            "/api/v1/products, product-service",
            "/api/v1/products/p1, product-service",
            "/api/v1/products/media/m1, product-service",
            "/api/v1/cart, product-service",
            "/api/v1/cart/items, product-service",
            "/api/v1/seller/shops/s1/products, product-service",
            "/api/v1/seller/shops/s1/products/p1, product-service",
            "/api/shortforms, shortform-service",
            "/api/shortforms/sf1, shortform-service",
            "/api/v1/categories, utility-service",
            "/api/v1/admin/categories/c1/status, utility-service",
            "/api/v1/coupons/me, coupon-service",
            "/api/v1/coupons/shops/s1, coupon-service",
            "/api/v1/shop-coupons/sc1/claims, coupon-service",
            "/api/v1/seller/coupons/shops/s1, coupon-service",
            "/api/v1/admin/coupons, coupon-service",
            "/api/v1/test/coupons/c1, coupon-service",
            "/api/v1/shop/list, shop-service",
            "/api/v1/shop/s1/subscription, shop-service",
            "/api/v1/shop/subscriptions/me, shop-service",
            "/api/v1/seller/shop/s1/notices/n1, shop-service",
            "/api/v1/seller/shops, shop-service",
            "/api/v1/seller/shops/url-availability, shop-service",
            "/api/v1/seller/shops/invitations/accept, shop-service",
            "/api/v1/seller/shops/media/u1/complete, shop-service"
    })
    void serviceApiGoesToItsService(String path, String expectedRoute) {
        assertThat(routeOf(path)).contains(expectedRoute);
    }

    @ParameterizedTest(name = "{0} 는 라우트하지 않음")
    @CsvSource({
            "/internal/profiles",
            "/internal/v1/lives/preview-auth",
            "/internal/v1/coupons/shops/sc1",
            "/api/v1/internal/shops/s1/status"
    })
    void internalApiIsNotRouted(String path) {
        assertThat(routeOf(path)).isEmpty();
    }

    private static Optional<String> routeOf(String path) {
        PathContainer container = PathContainer.parsePath(path);
        return ROUTES.stream()
                .filter(route -> route.patterns().stream().anyMatch(pattern -> pattern.matches(container)))
                .map(Route::id)
                .findFirst();
    }

    @SuppressWarnings("unchecked")
    private static List<Route> loadRoutes() {
        try (InputStream in = Files.newInputStream(Path.of("src/main/resources/application.yml"))) {
            Map<String, Object> root = new Yaml().load(in);
            Map<String, Object> spring = (Map<String, Object>) root.get("spring");
            Map<String, Object> cloud = (Map<String, Object>) spring.get("cloud");
            Map<String, Object> gateway = (Map<String, Object>) cloud.get("gateway");
            Map<String, Object> server = (Map<String, Object>) gateway.get("server");
            Map<String, Object> webflux = (Map<String, Object>) (server != null ? server.get("webflux") : gateway);
            List<Map<String, Object>> routes = (List<Map<String, Object>>) webflux.get("routes");
            PathPatternParser parser = new PathPatternParser();
            List<Route> result = new ArrayList<>();
            for (Map<String, Object> route : routes) {
                List<PathPattern> patterns = new ArrayList<>();
                for (Object predicate : (List<Object>) route.get("predicates")) {
                    String text = predicate.toString();
                    if (text.startsWith("Path=")) {
                        for (String pattern : text.substring("Path=".length()).split(",")) {
                            patterns.add(parser.parse(pattern.trim()));
                        }
                    }
                }
                result.add(new Route((String) route.get("id"), patterns));
            }
            return result;
        } catch (Exception exception) {
            throw new IllegalStateException("application.yml 라우트를 읽지 못했습니다", exception);
        }
    }

    private record Route(String id, List<PathPattern> patterns) {
    }
}
