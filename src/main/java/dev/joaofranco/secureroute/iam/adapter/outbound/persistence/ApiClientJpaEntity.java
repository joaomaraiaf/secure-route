package dev.joaofranco.secureroute.iam.adapter.outbound.persistence;

import dev.joaofranco.secureroute.iam.domain.ApiClient;
import dev.joaofranco.secureroute.iam.domain.ClientId;
import dev.joaofranco.secureroute.iam.domain.ClientStatus;
import dev.joaofranco.secureroute.iam.domain.Role;
import jakarta.persistence.CollectionTable;
import jakarta.persistence.Column;
import jakarta.persistence.ElementCollection;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.time.Instant;
import java.util.HashSet;
import java.util.Set;

@Entity
@Table(name = "iam_clients")
class ApiClientJpaEntity {

    @Id
    @Column(name = "id", nullable = false, length = 64)
    private String id;

    @Column(name = "display_name", nullable = false, length = 120)
    private String displayName;

    @Column(name = "secret_hash", nullable = false)
    private String secretHash;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 16)
    private ClientStatus status;

    @Column(name = "token_version", nullable = false)
    private long tokenVersion;

    @Version
    @Column(name = "version", nullable = false)
    private long version;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "iam_client_roles", joinColumns = @JoinColumn(name = "client_id"))
    @Enumerated(EnumType.STRING)
    @Column(name = "role", nullable = false, length = 32)
    private Set<Role> roles = new HashSet<>();

    protected ApiClientJpaEntity() {}

    static ApiClientJpaEntity fromDomain(ApiClient client) {
        ApiClientJpaEntity entity = new ApiClientJpaEntity();
        entity.id = client.id().value();
        entity.createdAt = client.createdAt();
        entity.apply(client);
        return entity;
    }

    void apply(ApiClient client) {
        this.displayName = client.displayName();
        this.secretHash = client.secretHash();
        this.status = client.status();
        this.tokenVersion = client.tokenVersion();
        this.updatedAt = client.updatedAt();
        this.roles.clear();
        this.roles.addAll(client.roles());
    }

    ApiClient toDomain() {
        return new ApiClient(
                new ClientId(id),
                displayName,
                secretHash,
                Set.copyOf(roles),
                status,
                tokenVersion,
                createdAt,
                updatedAt);
    }
}
