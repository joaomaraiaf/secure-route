package dev.joaofranco.secureroute.iam.application.service;

import dev.joaofranco.secureroute.iam.domain.ApiClient;

public record RegisteredClientResult(ApiClient client, String rawSecret) {}
