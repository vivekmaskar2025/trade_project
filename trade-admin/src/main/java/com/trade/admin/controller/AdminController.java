package com.trade.admin.controller;

import lombok.extern.slf4j.Slf4j;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.*;

@RestController
@Slf4j
public class AdminController {

	@PostMapping(value = "/getAdminUser")
	public ResponseEntity<Map<String, Object>> getAdminUser(
			@RequestParam(value = "adminId", required = true) String adminId,
			@RequestParam(value = "ref", required = false) String ref,
			@RequestHeader(value = "Client-Id", required = false) String clientId,
			@RequestHeader(value = "X-Request-Id", required = false) String requestId,
			@RequestBody(required = false) String body) {

		// Input validation
		if (adminId == null || adminId.trim().isEmpty()) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "adminId is required");
		}

		// Ensure we have a request-id for traceability
		if (requestId == null || requestId.isBlank()) {
			requestId = UUID.randomUUID().toString();
		}

		log.info("AdminController.getAdminUser | requestId={} | clientId={} | adminId={} | ref={}", mask(requestId),
				mask(clientId), mask(adminId), mask(ref));

		// Additional sample validation for ref
		if (ref != null && ref.length() > 200) {
			throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "ref is too long");
		}

		// Simulate business logic / DB fetch
		Map<String, Object> user = Map.of("adminId", adminId, "username", "john.doe", "email", "john.doe@example.com",
				"roles", List.of("ADMIN", "SUPPORT"));

		Map<String, Object> responseBody = new LinkedHashMap<>();
		responseBody.put("timestamp", Instant.now().toString());
		responseBody.put("requestId", requestId);
		responseBody.put("clientId", clientId);
		responseBody.put("adminId", adminId);
		responseBody.put("ref", ref);
		responseBody.put("receivedBodyPreview", preview(body));
		responseBody.put("user", user);

		return ResponseEntity.ok(responseBody);
	}

	private String preview(String s) {
		if (s == null)
			return null;
		return s.length() > 120 ? s.substring(0, 120) + "..." : s;
	}

	private String mask(String s) {
		if (s == null)
			return null;
		if (s.length() <= 6)
			return "****";
		return s.substring(0, 3) + "..." + s.substring(s.length() - 3);
	}
}
