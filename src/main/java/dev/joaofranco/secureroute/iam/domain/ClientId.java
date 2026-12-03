package dev.joaofranco.secureroute.iam.domain;

import java.util.regex.Pattern;

public record ClientId(String value) {

    private static final Pattern VALID_PATTERN = Pattern.compile("^[a-z0-9][a-z0-9-]{2,62}[a-z0-9]$");

    public ClientId {
        if (value == null || !VALID_PATTERN.matcher(value).matches()) {
            throw new IllegalArgumentException(
                    "ClientId must be 4-64 lowercase alphanumeric or hyphen characters without leading/trailing hyphen");
        }
    }
}
