package com.teamon5.gateway.config;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SwaggerAggregationController {

    @GetMapping("/swagger-services-config")
    public Map<String, Object> swaggerServicesConfig() {
        List<Map<String, String>> urls = GatewayServiceCatalog.apiDocs().stream()
                .map(doc -> {
                    Map<String, String> entry = new LinkedHashMap<>();
                    entry.put("name", doc.name());
                    entry.put("url", "/service-docs/" + doc.serviceId() + "/v3/api-docs");
                    return entry;
                })
                .toList();

        Map<String, Object> config = new LinkedHashMap<>();
        config.put("urls", urls);
        config.put("validatorUrl", "");
        if (!urls.isEmpty()) {
            config.put("urls.primaryName", urls.get(0).get("name"));
        }
        return config;
    }
}
