package com.trade.gateway.configs;

import org.springframework.cloud.gateway.route.RouteLocator;
import org.springframework.cloud.gateway.route.builder.RouteLocatorBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class GatewayRoutesLocatorConfig {

    @Bean
    public RouteLocator routes(RouteLocatorBuilder builder) {

        return builder.routes()

                .route("admin-service", r -> r
                        .path("/admin/**")
                        .uri("http://localhost:8082"))

                .route("auth-service", r -> r
                        .path("/auth/**")
                        .uri("http://localhost:8084"))

                .build();
    }
}
