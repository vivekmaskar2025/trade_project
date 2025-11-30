package com.trade.gateway.filters;

import java.time.Duration;
import java.util.Map;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cache.Cache;
import org.springframework.cache.CacheManager;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.server.ServerWebExchange;

import com.trade.gateway.exceptions.AuthException;

import lombok.extern.slf4j.Slf4j;
import reactor.core.publisher.Mono;

@Component
@Slf4j
public class JwtAuthServiceCallFilter implements GlobalFilter, Ordered {

	private final WebClient authClient;
	private final String authServiceBase;
	private final Cache tokenCache;
	private final Duration timeout;

	public JwtAuthServiceCallFilter(@Qualifier("authWebClient") WebClient authClient,
			@Value("${auth.service.url}") String authServiceBase, CacheManager cacheManager,
			@Value("${auth.service.timeout-ms:1500}") long timeoutMs) {

		this.authClient = authClient;
		this.authServiceBase = authServiceBase.endsWith("/")
				? authServiceBase.substring(0, authServiceBase.length() - 1)
				: authServiceBase;
		this.tokenCache = cacheManager.getCache("tokenCache");
		this.timeout = Duration.ofMillis(timeoutMs);
	}

	@Override
	public int getOrder() {
		return Ordered.HIGHEST_PRECEDENCE; // run first
	}

	@Override
	public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {

		String path = exchange.getRequest().getURI().getPath();

		// Allowlist for auth endpoints
		if (path.startsWith("/auth/login") || path.startsWith("/auth/register")) {
			return chain.filter(exchange);
		}

		String token = extractToken(exchange);
		if (!StringUtils.hasText(token)) {
			return Mono.error(new AuthException("Authorization token missing", 401));
		}

		// Try cache
		Cache.ValueWrapper v = tokenCache.get(token);
		if (v != null) {
			String principal = (String) v.get();
			exchange.getRequest().mutate().header("X-Principal", principal).build();
			return chain.filter(exchange);
		}

		// Call Auth service
		String url = authServiceBase + "/auth/validate";

		return authClient.get().uri(url).header(HttpHeaders.AUTHORIZATION, "Bearer " + token).retrieve()

				// 401 Unauthorized
				.onStatus(status -> status.value() == 401,
						resp -> resp.bodyToMono(Map.class).defaultIfEmpty(Map.of())
								.flatMap(b -> Mono.error(new AuthException("Invalid token", 401))))

				// 5xx errors
				.onStatus(status -> status.is5xxServerError(),
						resp -> Mono.error(new AuthException("Auth service error", 503)))

				.bodyToMono(Map.class).timeout(timeout)

				.flatMap(body -> {
					String uname = String.valueOf(body.getOrDefault("username", "unknown"));
					tokenCache.put(token, uname);
					exchange.getRequest().mutate().header("X-Principal", uname).build();
					return chain.filter(exchange);
				})

				.onErrorResume(err -> {
					if (err instanceof AuthException)
						return Mono.error(err);

					log.error("Auth service validation failed: {}", err.toString());
					return Mono.error(new AuthException("Auth service validation failed", 503));
				});
	}

	private String extractToken(ServerWebExchange exchange) {
		String auth = exchange.getRequest().getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
		if (StringUtils.hasText(auth)) {
			return auth.startsWith("Bearer ") ? auth.substring(7) : auth;
		}
		return exchange.getRequest().getHeaders().getFirst("X-Auth-Token");
	}
}
