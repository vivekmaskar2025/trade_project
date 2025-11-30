package com.trade.auth.configs;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

import com.trade.auth.filters.JwtAuthenticationFilter;

@Configuration
public class SecurityConfig {

	private final JwtAuthenticationFilter jwtFilter;

	public SecurityConfig(JwtAuthenticationFilter jwtFilter) {
		this.jwtFilter = jwtFilter;
	}

	@Bean
	public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {

		http
				// No need for csrf for REST APIs
				.csrf(csrf -> csrf.disable())

				// Authorization rules using new API
				.authorizeHttpRequests(auth -> auth
						// Public endpoints
						.requestMatchers("/login", "/register").permitAll()

						// Everything else requires authentication
						.anyRequest().authenticated())

				// No session (pure stateless JWT)
				.sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))

				// Add your JWT filter BEFORE UsernamePasswordAuthenticationFilter
				.addFilterBefore(jwtFilter, UsernamePasswordAuthenticationFilter.class)

				// Default exception handling
				.exceptionHandling(Customizer.withDefaults());

		return http.build();
	}
}
