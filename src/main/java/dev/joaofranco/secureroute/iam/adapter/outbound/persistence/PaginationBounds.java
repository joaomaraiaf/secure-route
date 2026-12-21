package dev.joaofranco.secureroute.iam.adapter.outbound.persistence;

final class PaginationBounds {

    static final int MAX_PAGE_SIZE = 100;

    private PaginationBounds() {}

    static void validate(int limit, int offset) {
        if (limit < 1 || limit > MAX_PAGE_SIZE) {
            throw new IllegalArgumentException("limit must be between 1 and " + MAX_PAGE_SIZE);
        }
        if (offset < 0) {
            throw new IllegalArgumentException("offset must not be negative");
        }
    }
}
