package dev.joaofranco.secureroute.iam.domain;

public enum Role {
    PARTNER_READ,
    PARTNER_WRITE,
    AUDITOR,
    ADMIN;

    public static Role fromName(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("Invalid role: must not be blank");
        }
        for (Role role : values()) {
            if (role.name().equals(raw)) {
                return role;
            }
        }
        throw new IllegalArgumentException("Unknown role: " + raw);
    }
}
