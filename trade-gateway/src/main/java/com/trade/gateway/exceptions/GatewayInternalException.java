package com.trade.gateway.exceptions;

import org.springframework.http.HttpStatus;

/** Use for internal unexpected errors in gateway. */
public class GatewayInternalException extends GatewayException {
    public GatewayInternalException(String message, Throwable t) {
        super(HttpStatus.INTERNAL_SERVER_ERROR, "GATEWAY_INTERNAL", message, t);
    }
}
