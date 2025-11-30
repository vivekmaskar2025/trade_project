package com.trade.gateway.filters;

import com.trade.gateway.crypto.AESCryptoService;
import lombok.extern.slf4j.Slf4j;
import org.reactivestreams.Publisher;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DataBufferUtils;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpResponseDecorator;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Objects;

/**
 * ResponseEncryptFilter (Base64 text mode)
 *
 * - Buffers the downstream response (with size guard), encrypts bytes using AESCryptoService.encryptBytes(byte[])
 *   which must return IV(16) || ciphertext bytes.
 * - Encodes encrypted bytes as Base64 text and returns that as the response body (UTF-8).
 *
 * Clients receive Base64(IV||ciphertext) — e.g. "UtTSOH5K...="
 */
@Component
@Slf4j
public class ResponseEncryptFilter implements GlobalFilter, Ordered {

    public static final String SKIP_ENCRYPT_HEADER = "X-Skip-Encrypt";
    public static final String ENCRYPTED_HEADER = "X-Encrypted";

    // Maximum bytes allowed to buffer for encryption (safety guard)
    private static final int MAX_FALLBACK_BYTES = 50 * 1024 * 1024; // 50 MB

    private final AESCryptoService aes;

    public ResponseEncryptFilter(AESCryptoService aes) {
        this.aes = Objects.requireNonNull(aes, "aes must not be null");
    }

    @Override
    public int getOrder() {
        // Must run before NettyWriteResponseFilter (-1) so decorator can wrap the proxied response.
        return -2;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        log.debug("ResponseEncryptFilter.filter invoked for path={}", exchange.getRequest().getPath());

        // Opt-out header
        if (exchange.getRequest().getHeaders().containsKey(SKIP_ENCRYPT_HEADER)) {
            log.debug("Skipping encryption because request contains {}", SKIP_ENCRYPT_HEADER);
            return chain.filter(exchange);
        }

        ServerHttpResponseDecorator decorated = new ServerHttpResponseDecorator(exchange.getResponse()) {

            @Override
            @SuppressWarnings("unchecked")
            public Mono<Void> writeWith(Publisher<? extends DataBuffer> body) {
                log.debug("Response decorator.writeWith() called for path={}", exchange.getRequest().getPath());

                HttpStatus status = (HttpStatus) getStatusCode();
                if (status != null && !HttpStatus.OK.equals(status)) {
                    log.debug("Not encrypting response because status={} (not 200 OK)", status);
                    return super.writeWith(body);
                }

                HttpHeaders headers = getHeaders();
                if (headers.containsKey(ENCRYPTED_HEADER)) {
                    log.debug("Not encrypting: response already contains {}", ENCRYPTED_HEADER);
                    return super.writeWith(body);
                }

                // Buffer the response (collect all DataBuffers) then encrypt+base64 it
                return Flux.from(body)
                        .collectList()
                        .flatMap(list -> {
                            int total = list.stream().mapToInt(DataBuffer::readableByteCount).sum();
                            if (total > MAX_FALLBACK_BYTES) {
                                // release and return original stream (to avoid OOM)
                                list.forEach(DataBufferUtils::release);
                                log.error("Response size {} exceeds fallback limit {} — returning original unencrypted stream", total, MAX_FALLBACK_BYTES);
                                return super.writeWith(Flux.fromIterable(list));
                            }

                            try {
                                byte[] merged = new byte[total];
                                int pos = 0;
                                for (DataBuffer db : list) {
                                    int c = db.readableByteCount();
                                    db.read(merged, pos, c);
                                    pos += c;
                                }
                                // release originals
                                list.forEach(DataBufferUtils::release);

                                // Preferred: use encryptBytes(byte[]) which returns IV||cipher raw bytes
                                byte[] encryptedBytes = attemptEncryptBytes(merged);

                                if (encryptedBytes == null) {
                                    // Last resort: use aes.encrypt(String) which returns Base64(IV||cipher)
                                    // If used, it's already Base64, so we can write it directly.
                                    String encStr = aes.encrypt(new String(merged, StandardCharsets.UTF_8));
                                    if (encStr == null) {
                                        log.error("aes.encrypt returned null; returning original payload");
                                        return super.writeWith(Flux.fromIterable(list));
                                    }
                                    byte[] outBytes = encStr.getBytes(StandardCharsets.UTF_8);
                                    headers.remove(HttpHeaders.CONTENT_LENGTH);
                                    headers.setContentLength(outBytes.length);
                                    headers.setContentType(MediaType.TEXT_PLAIN);
                                    headers.set(ENCRYPTED_HEADER, "AES-B64");
                                    return super.writeWith(Mono.just(getDelegate().bufferFactory().wrap(outBytes)));
                                } else {
                                    // encryptBytes returns raw IV||cipher; now Base64 encode it for textual response
                                    String b64 = Base64.getEncoder().encodeToString(encryptedBytes);
                                    byte[] outBytes = b64.getBytes(StandardCharsets.UTF_8);

                                    headers.remove(HttpHeaders.CONTENT_LENGTH);
                                    headers.setContentLength(outBytes.length);
                                    headers.setContentType(MediaType.TEXT_PLAIN);
                                    // mark as AES Base64 encoded
                                    headers.set(ENCRYPTED_HEADER, "AES-B64");

                                    return super.writeWith(Mono.just(getDelegate().bufferFactory().wrap(outBytes)));
                                }
                            } catch (Throwable t) {
                                // ensure release on error
                                list.forEach(DataBufferUtils::release);
                                log.error("Exception during response encryption", t);
                                return super.writeWith(Flux.fromIterable(list));
                            }
                        });
            }

            @Override
            public Mono<Void> writeAndFlushWith(Publisher<? extends Publisher<? extends DataBuffer>> body) {
                return writeWith(Flux.from(body).flatMapSequential(p -> Flux.from(p)));
            }
        };

        return chain.filter(exchange.mutate().response(decorated).build());
    }

    /**
     * Try to find and invoke encryptBytes(byte[]) on AESCryptoService reflectively.
     * Returns raw encrypted bytes (IV||cipher) or null if method unavailable/error.
     */
    private byte[] attemptEncryptBytes(byte[] raw) {
        try {
            Method m = aes.getClass().getMethod("encryptBytes", byte[].class);
            Object r = m.invoke(aes, (Object) raw);
            if (r instanceof byte[]) return (byte[]) r;
        } catch (NoSuchMethodException nsme) {
            // not available - that's ok
        } catch (Throwable t) {
            log.warn("Error invoking encryptBytes(byte[]) on AESCryptoService: {}", t.getMessage());
        }
        return null;
    }
}
