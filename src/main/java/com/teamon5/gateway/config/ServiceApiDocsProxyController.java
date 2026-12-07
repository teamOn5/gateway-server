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

import com.fasterxml.jackson.databind.ObjectMapper;

@RestController
public class ServiceApiDocsProxyController {

    private final WebClient webClient;
    private final GatewayOpenApiRewriter openApiRewriter;

    public ServiceApiDocsProxyController(@LoadBalanced WebClient.Builder loadBalancedWebClientBuilder) {
        this.webClient = loadBalancedWebClientBuilder.build();
        this.openApiRewriter = new GatewayOpenApiRewriter(new ObjectMapper());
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
                        .body(openApiRewriter.rewrite(body, gatewayOrigin)))
                .onErrorResume(exception -> Mono.just(ResponseEntity.notFound().build()));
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
