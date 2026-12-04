package com.teamon5.gateway.config;

import java.io.IOException;
import java.net.URI;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.Resource;
import org.springframework.core.io.UrlResource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.http.MediaType;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;
import org.springframework.web.reactive.function.server.ServerResponse;

@Configuration
public class SwaggerUiConfiguration {

    @Bean
    public RouterFunction<ServerResponse> swaggerUiRoutes() throws IOException {
        Resource swaggerUiLocation = swaggerUiLocation();
        String initializer = """
                window.onload = function() {
                  fetch('/swagger-services-config')
                    .then(function(response) { return response.json(); })
                    .then(function(config) {
                      var options = {
                        dom_id: '#swagger-ui',
                        deepLinking: true,
                        presets: [
                          SwaggerUIBundle.presets.apis,
                          SwaggerUIStandalonePreset
                        ],
                        plugins: [
                          SwaggerUIBundle.plugins.DownloadUrl
                        ],
                        layout: 'StandaloneLayout',
                        persistAuthorization: true,
                        validatorUrl: null
                      };

                      if (config.urls && config.urls.length > 0) {
                        options.urls = config.urls;
                        options['urls.primaryName'] = config.urls[0].name;
                      }

                      window.ui = SwaggerUIBundle(options);
                    })
                    .catch(function(error) {
                      console.error('Failed to load swagger services config', error);
                      window.ui = SwaggerUIBundle({
                        dom_id: '#swagger-ui',
                        deepLinking: true,
                        presets: [
                          SwaggerUIBundle.presets.apis,
                          SwaggerUIStandalonePreset
                        ],
                        plugins: [
                          SwaggerUIBundle.plugins.DownloadUrl
                        ],
                        layout: 'StandaloneLayout',
                        validatorUrl: null,
                        spec: {
                          openapi: '3.0.0',
                          info: {
                            title: 'No API documents',
                            description: 'api-docs 경로가 있는 서비스가 없습니다.',
                            version: '0.0.0'
                          },
                          paths: {}
                        }
                      });
                    });
                };
                """;

        return RouterFunctions.route()
                .GET("/swagger-ui/swagger-initializer.js",
                        request -> ServerResponse.ok()
                                .contentType(MediaType.valueOf("text/javascript"))
                                .bodyValue(initializer))
                .GET("/swagger-ui.html",
                        request -> ServerResponse.temporaryRedirect(URI.create("/swagger-ui/index.html")).build())
                .GET("/swagger-ui",
                        request -> ServerResponse.temporaryRedirect(URI.create("/swagger-ui/index.html")).build())
                .resources("/swagger-ui/**", swaggerUiLocation)
                .build();
    }

    private static Resource swaggerUiLocation() throws IOException {
        Resource[] indexes = new PathMatchingResourcePatternResolver()
                .getResources("classpath*:META-INF/resources/webjars/swagger-ui/*/index.html");
        if (indexes.length == 0) {
            throw new IllegalStateException("classpath에서 swagger-ui webjar를 찾을 수 없습니다.");
        }
        String url = indexes[0].getURL().toExternalForm();
        int slash = url.lastIndexOf('/');
        return new UrlResource(url.substring(0, slash + 1));
    }
}
