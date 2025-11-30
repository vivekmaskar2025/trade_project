package com.trade.auth.utils;

import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.Map;
import java.util.Optional;

import javax.crypto.SecretKey;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import jakarta.annotation.PostConstruct;

@Component
public class JwtUtil {

	@Value("${jwt.secret}")
	private String secret;

	@Value("${jwt.expiration.seconds:3600}")
	private long expirationSeconds;

	private Key signingKey;
	private JwtParser jwtParser;

	@PostConstruct
	public void init() {
		this.signingKey = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
		this.jwtParser = Jwts.parser().verifyWith((SecretKey) signingKey).build();
	}

	/**
	 * Generate a JWT using the new non-deprecated claims API.
	 */
	public String generateToken(String username) {

		Instant now = Instant.now();
		Instant exp = now.plus(expirationSeconds, ChronoUnit.SECONDS);

		Map<String, Object> claims = Jwts.claims().add("sub", username).add("iat", Date.from(now)) // NON-DEPRECATED
																									// (claims mutator)
				.add("exp", Date.from(exp)) // NON-DEPRECATED
				.build();

		return Jwts.builder().claims(claims).signWith(signingKey) // non-deprecated
				.compact();
	}

	/**
	 * Parse token and return Claims safely.
	 */
	public Optional<Jws<Claims>> parse(String token) {
		try {
			return Optional.of(jwtParser.parseSignedClaims(token));
		} catch (JwtException ex) {
			return Optional.empty();
		}
	}

	public boolean validate(String token) {
		return parse(token).isPresent();
	}

	public Optional<String> getUsername(String token) {
		return parse(token).map(j -> j.getPayload().get("sub", String.class));
	}

	public Optional<Date> getExpiration(String token) {
		return parse(token).map(j -> j.getPayload().get("exp", Date.class));
	}
}
