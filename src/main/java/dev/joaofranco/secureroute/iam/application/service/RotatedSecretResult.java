package dev.joaofranco.secureroute.iam.application.service;

import dev.joaofranco.secureroute.iam.domain.ClientId;
import java.time.Instant;

public record RotatedSecretResult(ClientId clientId, long tokenVersion, String rawSecret, Instant rotatedAt) {}
