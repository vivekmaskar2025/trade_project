package com.trade.gateway.exceptions;

import org.springframework.http.HttpStatus;

/**
 * Base runtime exception used by the gateway.
 * Carries an HttpStatus and a machine-friendly error code.
 */
public class GatewayException extends RuntimeException {
    private final HttpStatus status;
    private final String code;

    public GatewayException(HttpStatus status, String code, String message) {
        super(message);
        this.status = status;
        this.code = code;
    }

    public GatewayException(HttpStatus status, String code, String message, Throwable cause) {
        super(message, cause);
        this.status = status;
        this.code = code;
    }

    public HttpStatus getStatus() { return status; }
    public String getCode() { return code; }
}
