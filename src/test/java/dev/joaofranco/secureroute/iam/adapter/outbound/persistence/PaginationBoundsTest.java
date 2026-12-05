package dev.joaofranco.secureroute.iam.adapter.outbound.persistence;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class PaginationBoundsTest {

    @Test
    void shouldAllowExactBoundaryValues() {
        assertThatCode(() -> PaginationBounds.validate(1, 0)).doesNotThrowAnyException();
        assertThatCode(() -> PaginationBounds.validate(100, 50)).doesNotThrowAnyException();
    }

    @Test
    void shouldRejectOutOfRangeLimitOrNegativeOffset() {
        assertThatThrownBy(() -> PaginationBounds.validate(0, 0)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> PaginationBounds.validate(-1, 0)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> PaginationBounds.validate(101, 0)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> PaginationBounds.validate(10, -1)).isInstanceOf(IllegalArgumentException.class);
    }
}
