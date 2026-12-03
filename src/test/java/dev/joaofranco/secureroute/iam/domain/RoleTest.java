package dev.joaofranco.secureroute.iam.domain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class RoleTest {

    @ParameterizedTest
    @EnumSource(Role.class)
    void shouldParseEveryCanonicalRoleName(Role expected) {
        assertThat(Role.fromName(expected.name())).isEqualTo(expected);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   ", "admin", "Admin", " ADMIN", "ADMIN ", "SUPER_ADMIN", "PARTNER-READ"})
    void shouldRejectNullBlankNonCanonicalOrUnknownRoles(String invalid) {
        assertThatThrownBy(() -> Role.fromName(invalid))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("role");
    }
}
