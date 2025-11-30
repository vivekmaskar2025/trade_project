package com.trade.gateway.exceptions;

public class AuthException extends RuntimeException {
	private final int status;

	public AuthException(String msg, int status) {
		super(msg);
		this.status = status;
	}

	public int getStatus() {
		return status;
	}
}
