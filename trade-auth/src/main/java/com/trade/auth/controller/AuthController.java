package com.trade.auth.controller;

import java.util.Map;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.trade.auth.service.UserService;
import com.trade.auth.utils.JwtUtil;

@RestController
public class AuthController {

	private final UserService userService;
	private final JwtUtil jwtUtil;

	public AuthController(UserService userService, JwtUtil jwtUtil) {
		this.userService = userService;
		this.jwtUtil = jwtUtil;
	}

	@PostMapping("/login")
	public ResponseEntity<?> login(@RequestBody Map<String, String> body) {
		String u = body.get("username");
		String p = body.get("password");
		if (u == null || p == null)
			return ResponseEntity.badRequest().body(Map.of("error", "invalid_request"));
		if (!userService.validate(u, p))
			return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "invalid_credentials"));
		String token = jwtUtil.generateToken(u);
		return ResponseEntity.ok(Map.of("token", token));
	}

	// This endpoint is used by gateway for validation/introspection
	@GetMapping("/validate")
	public ResponseEntity<?> validate() {
		return ResponseEntity.ok(Map.of("username", "test"));
	}

	@PostMapping("/register")
	public ResponseEntity<?> register(@RequestBody Map<String, String> body) {
		String u = body.get("username"), p = body.get("password");
		if (u == null || p == null)
			return ResponseEntity.badRequest().body(Map.of("error", "invalid_request"));
		userService.register(u, p);
		return ResponseEntity.status(HttpStatus.CREATED).body(Map.of("status", "ok"));
	}
}
