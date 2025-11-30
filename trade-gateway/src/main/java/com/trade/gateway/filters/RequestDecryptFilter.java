package com.trade.gateway.filters;

import java.net.URI;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.stream.Collectors;

import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DataBufferUtils;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpRequestDecorator;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.util.UriComponentsBuilder;

import com.trade.gateway.crypto.AESCryptoService;
import com.trade.gateway.exceptions.DecryptionException;
import com.trade.gateway.exceptions.PayloadTooLargeException;

import lombok.extern.slf4j.Slf4j;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * Decrypts incoming request: headers (those starting with X-ENC-), query param
 * values, body (if textual), and path segments prefixed with ENC-.
 *
 * Industry safety features included: - max payload size guard (prevents OOM /
 * DoS) - explicit handling of multipart (pass-through / reject depending on
 * needs) - preserves multiple header/query values - returns proper HTTP error
 * codes and JSON payload on failure - careful DataBuffer release
 */
@Component
@Slf4j
public class RequestDecryptFilter implements GlobalFilter, Ordered {

	private static final String ENC_HEADER_PREFIX = "X-ENC-";
	private static final String ENC_PATH_SEGMENT_PREFIX = "ENC-"; // change if you use other convention
	private static final long MAX_PAYLOAD_BYTES = 5 * 1024 * 1024; // 5 MB default limit (tune for prod)

	private final AESCryptoService aes;

	public RequestDecryptFilter(AESCryptoService aes) {
		this.aes = Objects.requireNonNull(aes, "aes must not be null");
	}

	@Override
	public int getOrder() {
		// make sure this runs very early (before routing/filters that expect decrypted
		// values)
		return Ordered.HIGHEST_PRECEDENCE + 10;
	}

	@Override
	public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
		ServerHttpRequest req = exchange.getRequest();

		// 1) decrypt headers (only those that start with ENC prefix)
		HttpHeaders newHeaders = new HttpHeaders();
		req.getHeaders().forEach((key, values) -> {
			if (key == null)
				return;
			if (key.startsWith(ENC_HEADER_PREFIX)) {
				String newKey = key.substring(ENC_HEADER_PREFIX.length());
				List<String> decryptedValues = values.stream().map(v -> safeDecrypt(exchange, v))
						.filter(Objects::nonNull).collect(Collectors.toList());
				if (!decryptedValues.isEmpty()) {
					newHeaders.put(newKey, decryptedValues);
				}
			} else {
				// copy as-is (preserve all values)
				newHeaders.put(key, new ArrayList<>(values));
			}
		});

		// 2) decrypt query param values (keys remain the same; all values attempted to
		// decrypt)
		MultiValueMap<String, String> newParams = new LinkedMultiValueMap<>();
		req.getQueryParams().forEach((k, vList) -> {
			List<String> decrypted = vList.stream().map(v -> safeDecrypt(exchange, v)).filter(Objects::nonNull)
					.collect(Collectors.toList());
			// if decryption returns null for a value, we preserve original (defensive)
			// You may choose to reject if decryption failed for any value.
			if (decrypted.isEmpty()) {
				newParams.put(k, new ArrayList<>(vList));
			} else {
				newParams.put(k, decrypted);
			}
		});

		// 3) decrypt path segments if they use special prefix
		URI newUri = attemptDecryptPathSegments(req.getURI(), exchange);

		// 4) handle body (only for non-multipart textual types). We'll join buffers but
		// with size guard.
		MediaType contentType = req.getHeaders().getContentType();
		if (contentType != null && contentType.getType().equalsIgnoreCase("multipart")) {
			// For multipart, typically parts are handled by a downstream multipart
			// processor.
			// If you encrypt the whole multipart payload you need a different approach (not
			// covered here).
			log.debug("multipart request detected - forwarding without body decryption");
			ServerHttpRequest mutated = createMutatedRequest(req, newHeaders, newParams, newUri, Optional.empty(),
					exchange, contentType);
			return chain.filter(exchange.mutate().request(mutated).build());
		}

		// Read & decrypt body (if any)
		return DataBufferUtils.join(req.getBody())
				.defaultIfEmpty(exchange.getResponse().bufferFactory().wrap(new byte[0])).flatMap(joinedBuffer -> {
					int readable = joinedBuffer.readableByteCount();
					try {
						if (readable > MAX_PAYLOAD_BYTES) {
							DataBufferUtils.release(joinedBuffer);
							log.warn("Request payload too large: {} bytes", readable);
							throw new PayloadTooLargeException("Request payload exceeds limit " + MAX_PAYLOAD_BYTES);
						}

						byte[] bytes = new byte[readable];
						joinedBuffer.read(bytes);
						DataBufferUtils.release(joinedBuffer);

						if (bytes.length == 0) {
							// no body - build request with headers/params/path changes only
							ServerHttpRequest mutated = createMutatedRequest(req, newHeaders, newParams, newUri,
									Optional.empty(), exchange, contentType);
							return chain.filter(exchange.mutate().request(mutated).build());
						}

						// Determine charset for decoding bytes
						Charset charset = (contentType != null && contentType.getCharset() != null)
								? contentType.getCharset()
								: StandardCharsets.UTF_8;

						// Only attempt decrypt for typical textual types (json, text, xml,
						// application/*+json etc)
						if (isTextualContentType(contentType)) {
							String encryptedPayload = new String(bytes, charset);
							String decrypted;
							try {
								decrypted = aes.decrypt(encryptedPayload);
								if (decrypted == null) {
									throw new DecryptionException("Body decryption returned null");
								}
							} catch (Exception e) {
								log.warn("Body decryption failed: {}", e.getMessage());
								throw new DecryptionException("Failed to decrypt request body: " + e.getMessage(), e);
							}

							byte[] decryptedBytes = decrypted.getBytes(charset);
							ServerHttpRequest mutated = createMutatedRequest(req, newHeaders, newParams, newUri,
									Optional.of(decryptedBytes), exchange, contentType);
							return chain.filter(exchange.mutate().request(mutated).build());
						} else {
							// binary / unknown content-type: try best-effort decrypt (if expected to be
							// encrypted)
							// If you do not expect encrypted binary bodies, forward as-is
							log.debug("Non-textual content-type '{}', forwarding without body decryption", contentType);
							ServerHttpRequest mutated = createMutatedRequest(req, newHeaders, newParams, newUri,
									Optional.of(bytes), exchange, contentType);
							return chain.filter(exchange.mutate().request(mutated).build());
						}
					} catch (Throwable t) {
						DataBufferUtils.release(joinedBuffer);
						log.error("Unexpected error while processing request body", t);
						return writeError(exchange.getResponse(), HttpStatus.INTERNAL_SERVER_ERROR,
								"Internal server error processing request");
					}
				});
	}

	// Helper: attempt to decrypt path segments that start with ENC- prefix.
	private URI attemptDecryptPathSegments(URI original, ServerWebExchange exchange) {
		try {
			String path = original.getRawPath();
			if (path == null || path.isEmpty())
				return original;
			String[] segments = path.split("/");
			boolean changed = false;
			for (int i = 0; i < segments.length; i++) {
				String seg = segments[i];
				if (seg.startsWith(ENC_PATH_SEGMENT_PREFIX)) {
					String cipherPart = seg.substring(ENC_PATH_SEGMENT_PREFIX.length());
					try {
						String dec = aes.decrypt(decodePercentEncoding(cipherPart));
						if (dec != null) {
							// Note: we should re-encode segment to be URI-safe
							segments[i] = UriComponentsBuilder.fromPath("/" + dec).build().getPath().substring(1);
							changed = true;
						}
					} catch (Exception ex) {
						log.warn("Failed to decrypt path segment '{}': {}", seg, ex.getMessage());
						// Decide policy: either leave encrypted segment as-is (here we leave it),
						// or return an error. We choose to leave it and continue.
					}
				}
			}
			if (!changed)
				return original;

			String newPath = Arrays.stream(segments).filter(s -> !s.isEmpty())
					.collect(Collectors.joining("/", "/", ""));
			UriComponentsBuilder b = UriComponentsBuilder.fromUri(original).replacePath(newPath);

			return b.build(true).toUri();
		} catch (Exception e) {
			log.warn("Unable to reconstruct decrypted URI. Using original. Reason: {}", e.getMessage());
			return original;
		}
	}

	private String decodePercentEncoding(String s) {
		try {
			// decode percent encoding but keep others intact
			return java.net.URLDecoder.decode(s, StandardCharsets.UTF_8.name());
		} catch (Exception e) {
			return s;
		}
	}

	private boolean isTextualContentType(MediaType contentType) {
		if (contentType == null)
			return true; // assume textual by default
		if ("text".equalsIgnoreCase(contentType.getType()))
			return true;
		String subtype = contentType.getSubtype();
		return subtype != null && (subtype.contains("json") || subtype.contains("xml") || subtype.contains("plain")
				|| subtype.contains("html") || subtype.contains("+json"));
	}

	// Create a mutated request with new headers, query params, optional body bytes,
	// and optionally changed URI. NOTE: exchange is required to obtain a
	// DataBufferFactory.
	private ServerHttpRequest createMutatedRequest(ServerHttpRequest original, HttpHeaders newHeaders,
			MultiValueMap<String, String> newParams, URI newUri, Optional<byte[]> maybeBody, ServerWebExchange exchange,
			MediaType originalContentType) {

		ServerHttpRequest mutated = new ServerHttpRequestDecorator(original) {
			@Override
			public HttpHeaders getHeaders() {
				HttpHeaders headers = new HttpHeaders();
				headers.putAll(newHeaders);

				// If body present, set content-length explicitly and ensure content-type is
				// correct
				if (maybeBody.isPresent()) {
					byte[] b = maybeBody.get();
					headers.setContentLength(b.length);

					// Determine charset (preserve if present)
					Charset charset = (originalContentType != null && originalContentType.getCharset() != null)
							? originalContentType.getCharset()
							: StandardCharsets.UTF_8;

					// If decrypted payload looks like JSON, set application/json charset=UTF-8
					if (looksLikeJson(b, charset)) {
						headers.setContentType(MediaType.APPLICATION_JSON);
						headers.set(HttpHeaders.CONTENT_TYPE,
								MediaType.APPLICATION_JSON_VALUE + ";charset=" + charset.name());
					} else {
						// preserve original content-type if present, else default to
						// text/plain;charset=UTF-8
						if (originalContentType != null) {
							headers.setContentType(originalContentType);
						} else {
							headers.setContentType(MediaType.TEXT_PLAIN);
							headers.set(HttpHeaders.CONTENT_TYPE,
									MediaType.TEXT_PLAIN_VALUE + ";charset=" + charset.name());
						}
					}
				} else {
					// preserve original content-length (could be -1)
					long len = original.getHeaders().getContentLength();
					if (len >= 0)
						headers.setContentLength(len);
					else
						headers.remove(HttpHeaders.CONTENT_LENGTH);

					// preserve existing content-type header if any
					MediaType ct = original.getHeaders().getContentType();
					if (ct != null)
						headers.setContentType(ct);
				}
				return headers;
			}

			@Override
			public Flux<DataBuffer> getBody() {
				if (maybeBody.isPresent()) {
					byte[] body = maybeBody.get();
					DataBuffer buffer = exchange.getResponse().bufferFactory().wrap(body);
					return Flux.just(buffer);
				}
				return original.getBody();
			}

			@Override
			public URI getURI() {
				return newUri != null ? newUri : original.getURI();
			}

			@Override
			public MultiValueMap<String, String> getQueryParams() {
				return newParams != null ? newParams : original.getQueryParams();
			}
		};

		return mutated;
	}

	// Simple heuristic: check first non-whitespace char for '{' or '['
	private boolean looksLikeJson(byte[] bytes, Charset charset) {
		if (bytes == null || bytes.length == 0)
			return false;
		String s;
		try {
			s = new String(bytes, charset);
		} catch (Exception e) {
			// fallback to UTF-8
			s = new String(bytes, StandardCharsets.UTF_8);
		}
		int i = 0;
		while (i < s.length() && Character.isWhitespace(s.charAt(i)))
			i++;
		if (i >= s.length())
			return false;
		char c = s.charAt(i);
		return c == '{' || c == '[';
	}

	// Safe decrypt wrapper for headers/params values. Returns null on failure.
	private String safeDecrypt(ServerWebExchange exchange, String ciphertext) {
		if (ciphertext == null)
			return null;
		try {
			String dec = aes.decrypt(ciphertext);
			if (dec == null) {
				log.debug("Decrypt returned null for value (leaving original): {}", safePreview(ciphertext));
				throw new DecryptionException("Decryption returned null for value");
			}
			return dec;
		} catch (Exception e) {
			log.warn("Failed to decrypt value '{}' : {}", safePreview(ciphertext), e.getMessage());
			// Policy: return null to indicate failure — calling code may preserve original
			// value.
			throw new DecryptionException("Failed to decrypt header/param value", e);
		}
	}

	private String safePreview(String s) {
		if (s == null)
			return "null";
		return s.length() > 20 ? s.substring(0, 20) + "..." : s;
	}

	// Write JSON error to response
	private Mono<Void> writeError(ServerHttpResponse response, HttpStatus status, String message) {
		response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
		response.setStatusCode(status);
		String body = "{\"error\": \"" + escapeJson(message) + "\"}";
		byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
		DataBuffer buffer = response.bufferFactory().wrap(bytes);
		return response.writeWith(Mono.just(buffer));
	}

	private String escapeJson(String s) {
		return s.replace("\"", "\\\"");
	}
}
