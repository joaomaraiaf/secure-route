package dev.joaofranco.secureroute.iam.domain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class ClientIdTest {

    @ParameterizedTest
    @ValueSource(
            strings = {
                "abcd",
                "partner-acme",
                "a1b2",
                "client-01-prod",
                "a234567890123456789012345678901234567890123456789012345678901234"
            })
    void shouldAcceptValidClientIds(String raw) {
        ClientId id = new ClientId(raw);

        assertThat(id.value()).isEqualTo(raw);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(
            strings = {
                "   ",
                "abc",
                "a2345678901234567890123456789012345678901234567890123456789012345",
                "-partner",
                "partner-",
                "Partner-Acme",
                "partner_acme",
                "partner acme",
                "partner.acme",
                "partner/acme",
                "partner\nacme",
                "parceiro-ç"
            })
    void shouldRejectInvalidClientIds(String invalid) {
        assertThatThrownBy(() -> new ClientId(invalid))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("ClientId");
    }

    @Test
    void shouldExposeValueEquality() {
        assertThat(new ClientId("partner-acme")).isEqualTo(new ClientId("partner-acme"));
        assertThat(new ClientId("partner-acme")).isNotEqualTo(new ClientId("partner-beta"));
    }
}
