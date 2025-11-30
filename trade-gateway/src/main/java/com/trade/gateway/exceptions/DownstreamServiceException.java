package com.trade.gateway.exceptions;

import org.springframework.http.HttpStatus;

/** Thrown when downstream service returned error or gateway failed to call downstream. */
public class DownstreamServiceException extends GatewayException {
    private final String downstreamService;
    private final int downstreamStatus;

    public DownstreamServiceException(String service, int downstreamStatus, String message) {
        super(HttpStatus.BAD_GATEWAY, "DOWNSTREAM_ERROR",
                String.format("%s returned status=%d: %s", service, downstreamStatus, message));
        this.downstreamService = service;
        this.downstreamStatus = downstreamStatus;
    }

    public DownstreamServiceException(String service, int downstreamStatus, String message, Throwable t) {
        super(HttpStatus.BAD_GATEWAY, "DOWNSTREAM_ERROR",
                String.format("%s returned status=%d: %s", service, downstreamStatus, message), t);
        this.downstreamService = service;
        this.downstreamStatus = downstreamStatus;
    }

    public String getDownstreamService() { return downstreamService; }
    public int getDownstreamStatus() { return downstreamStatus; }
}
