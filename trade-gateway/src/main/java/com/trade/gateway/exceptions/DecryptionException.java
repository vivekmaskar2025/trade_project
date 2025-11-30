package com.trade.gateway.exceptions;

import org.springframework.http.HttpStatus;

/** Thrown when decryption of headers/params/body/path fails. */
public class DecryptionException extends GatewayException {
    public DecryptionException(String message) {
        super(HttpStatus.BAD_REQUEST, "DECRYPTION_FAILED", message);
    }
    public DecryptionException(String message, Throwable t) {
        super(HttpStatus.BAD_REQUEST, "DECRYPTION_FAILED", message, t);
    }
}
