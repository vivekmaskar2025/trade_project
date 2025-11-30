package com.trade.gateway.exceptions;

import org.springframework.http.HttpStatus;

/** Thrown when the request body is too large. */
public class PayloadTooLargeException extends GatewayException {
    public PayloadTooLargeException(String message) {
        super(HttpStatus.PAYLOAD_TOO_LARGE, "PAYLOAD_TOO_LARGE", message);
    }
}
