package com.trade.gateway.filters;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

import org.springframework.boot.web.reactive.error.ErrorWebExceptionHandler;
import org.springframework.core.Ordered;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DataBufferFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.bind.support.WebExchangeBindException;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.server.ServerWebExchange;

import com.trade.gateway.exceptions.AuthException;
import com.trade.gateway.exceptions.DownstreamServiceException;
import com.trade.gateway.exceptions.GatewayException;

import lombok.extern.slf4j.Slf4j;
import reactor.core.publisher.Mono;

@Slf4j
@Component
public class GatewayExceptionHandlerFilter implements ErrorWebExceptionHandler, Ordered {

	// If you use Jackson or other ObjectMapper, you can serialize to JSON nicely.
	// We'll build the map manually to avoid heavy wiring here.

	// ExceptionHandlerFilter: run late (after routing and most processing) but
	// before response-transforming filters
	@Override
	public int getOrder() {
		return Ordered.LOWEST_PRECEDENCE - 50;
	}

	@Override
	public Mono<Void> handle(ServerWebExchange exchange, Throwable ex) {
		// If response already committed, give up
		if (exchange.getResponse().isCommitted()) {
			log.warn("Response already committed while handling exception: {}", ex.getMessage());
			return Mono.error(ex);
		}

		HttpStatus status = HttpStatus.INTERNAL_SERVER_ERROR;
		String code = "INTERNAL_ERROR";
		String message = "Unexpected error";
		Map<String, Object> extra = new LinkedHashMap<>();
		if (ex instanceof AuthException) {
			AuthException ae = (AuthException) ex;
			// The AuthException in your gateway stores HTTP status (int) — map it to
			// HttpStatus safely.
			int st = getStatusFromAuthException(ae);
			try {
				status = HttpStatus.valueOf(st);
			} catch (Exception ignored) {
				status = HttpStatus.UNAUTHORIZED;
			}
			code = "AUTH_ERROR";
			message = ae.getMessage() != null ? ae.getMessage() : "Authentication/Authorization failed";
			// include relevant minimal details
			extra.put("auth", "failed");
			// log at warn level for auth failures
			if (status.is4xxClientError()) {
				log.warn("Auth failure handled: status={}, message={}", status.value(), message);
			} else {
				log.error("Auth service failure: status={}, message={}", status.value(), message, ex);
			}
		} // Normalize the exception types
		else if (ex instanceof GatewayException) {
			GatewayException ge = (GatewayException) ex;
			status = ge.getStatus();
			code = ge.getCode();
			message = ge.getMessage();
			if (ge instanceof DownstreamServiceException) {
				DownstreamServiceException dse = (DownstreamServiceException) ge;
				extra.put("downstreamService", dse.getDownstreamService());
				extra.put("downstreamStatus", dse.getDownstreamStatus());
			}
		} else if (ex instanceof ResponseStatusException) {
			ResponseStatusException rse = (ResponseStatusException) ex;
			status = (HttpStatus) rse.getStatusCode();
			message = rse.getReason() != null ? rse.getReason() : rse.getMessage();
			code = "RESPONSE_STATUS";
		} else if (ex instanceof WebExchangeBindException) {
			status = HttpStatus.BAD_REQUEST;
			code = "BAD_REQUEST";
			message = "Request binding/validation failed";
		} else if (ex instanceof java.util.concurrent.TimeoutException) {
			status = HttpStatus.GATEWAY_TIMEOUT;
			code = "DOWNSTREAM_TIMEOUT";
			message = "Downstream call timed out";
		} else {
			// fallback: include class name in message for easier debugging in logs
			message = ex.getMessage() != null ? ex.getMessage() : ex.getClass().getSimpleName();
		}

		// Log severity dependent on status
		if (status.is5xxServerError()) {
			log.error("Handling error, status={}, code={}, ex={}", status, code, ex.toString(), ex);
		} else {
			log.warn("Handling error, status={}, code={}, ex={}", status, code, ex.toString());
		}

		// Build JSON body
		Map<String, Object> body = new LinkedHashMap<>();
		body.put("timestamp", Instant.now().toString());
		body.put("status", status.value());
		body.put("error", status.getReasonPhrase());
		body.put("code", code);
		body.put("message", message);
		body.put("path", exchange.getRequest().getPath().value());
		if (!extra.isEmpty())
			body.put("details", extra);

		// In non-prod you may include: body.put("trace",
		// ExceptionUtils.getStackTrace(ex));

		// Write response
		exchange.getResponse().setStatusCode(status);
		exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);
		DataBufferFactory bufferFactory = exchange.getResponse().bufferFactory();
		byte[] bytes;
		try {
			// Use Jackson if available, else simple manual map->json building
			com.fasterxml.jackson.databind.ObjectMapper mapper = new com.fasterxml.jackson.databind.ObjectMapper();
			bytes = mapper.writeValueAsBytes(body);
		} catch (Throwable t) {
			// fallback to naive formatting
			String text = String.format("{\"message\":\"%s\"}", message.replace("\"", "\\\""));
			bytes = text.getBytes(StandardCharsets.UTF_8);
		}
		DataBuffer buffer = bufferFactory.wrap(bytes);
		return exchange.getResponse().writeWith(Mono.just(buffer));
	}

	private int getStatusFromAuthException(AuthException ae) {
		try {
			// try direct getter if available
			return ae.getStatus();
		} catch (Throwable t) {
			// fallback to 401
			return 401;
		}
	}
}
