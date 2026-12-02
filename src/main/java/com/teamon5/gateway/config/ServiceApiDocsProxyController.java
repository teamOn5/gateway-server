package com.teamon5.gateway.config;

import org.springframework.cloud.client.loadbalancer.LoadBalanced;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

@RestController
public class ServiceApiDocsProxyController {

    private final WebClient webClient;
    private final ObjectMapper objectMapper = new ObjectMapper();

    public ServiceApiDocsProxyController(@LoadBalanced WebClient.Builder loadBalancedWebClientBuilder) {
        this.webClient = loadBalancedWebClientBuilder.build();
    }

    @GetMapping("/service-docs/{serviceId}/v3/api-docs")
    public Mono<ResponseEntity<String>> apiDocs(@PathVariable String serviceId, ServerWebExchange exchange) {
        return GatewayServiceCatalog.find(serviceId)
                .map(doc -> fetch(doc, origin(exchange)))
                .orElseGet(() -> Mono.just(ResponseEntity.notFound().build()));
    }

    private Mono<ResponseEntity<String>> fetch(GatewayServiceCatalog.ServiceDoc doc, String gatewayOrigin) {
        return webClient.get()
                .uri("http://" + doc.serviceId() + doc.apiDocsPath())
                .retrieve()
                .bodyToMono(String.class)
                .map(body -> ResponseEntity.ok()
                        .contentType(MediaType.APPLICATION_JSON)
                        .body(withGatewayServer(body, gatewayOrigin)))
                .onErrorResume(exception -> Mono.just(ResponseEntity.notFound().build()));
    }

    private String withGatewayServer(String body, String gatewayOrigin) {
        try {
            JsonNode root = objectMapper.readTree(body);
            if (root instanceof ObjectNode object) {
                ArrayNode servers = objectMapper.createArrayNode();
                ObjectNode server = objectMapper.createObjectNode();
                server.put("url", gatewayOrigin);
                servers.add(server);
                object.set("servers", servers);
                return objectMapper.writeValueAsString(object);
            }
        } catch (Exception ignored) {
            return body;
        }
        return body;
    }

    private static String origin(ServerWebExchange exchange) {
        var uri = exchange.getRequest().getURI();
        int port = uri.getPort();
        if (port < 0) {
            return uri.getScheme() + "://" + uri.getHost();
        }
        return uri.getScheme() + "://" + uri.getHost() + ":" + port;
    }
}
