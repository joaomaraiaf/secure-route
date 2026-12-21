package dev.joaofranco.secureroute.iam.application.service;

import dev.joaofranco.secureroute.iam.domain.Role;
import java.time.Instant;
import java.util.Set;

public record IssuedTokenResult(
        String accessToken, String tokenType, long expiresInSeconds, Instant expiresAt, Set<Role> roles) {}
