//package com.trade.gateway.filters;
//
//import org.springframework.cloud.gateway.filter.GatewayFilterChain;
//import org.springframework.cloud.gateway.filter.GlobalFilter;
//import org.springframework.core.Ordered;
//import org.springframework.http.server.reactive.ServerHttpRequest;
//import org.springframework.stereotype.Component;
//import org.springframework.web.server.ServerWebExchange;
//
//import reactor.core.publisher.Mono;
//
//@Component
//public class CorrelationFilter implements GlobalFilter, Ordered {
//	public static final String REQ_ID = "X-Request-Id";
//
//	@Override
//	public int getOrder() {
//		return Ordered.HIGHEST_PRECEDENCE;
//	}
//
//	@Override
//	public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
//		String id = exchange.getRequest().getHeaders().getFirst(REQ_ID);
//		if (id == null || id.isEmpty()) {
//			id = java.util.UUID.randomUUID().toString();
//			ServerHttpRequest mutated = exchange.getRequest().mutate().header(REQ_ID, id).build();
//			return chain.filter(exchange.mutate().request(mutated).build());
//		}
//		return chain.filter(exchange);
//	}
//}
