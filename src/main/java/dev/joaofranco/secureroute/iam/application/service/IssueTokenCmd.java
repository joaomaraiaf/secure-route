package dev.joaofranco.secureroute.iam.application.service;

import dev.joaofranco.secureroute.iam.domain.Role;
import java.util.Set;

public record IssueTokenCmd(String rawClientId, String rawSecret, Set<Role> requestedRoles) {}
