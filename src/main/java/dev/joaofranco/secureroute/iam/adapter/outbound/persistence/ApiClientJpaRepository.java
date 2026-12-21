package dev.joaofranco.secureroute.iam.adapter.outbound.persistence;

import org.springframework.data.jpa.repository.JpaRepository;

interface ApiClientJpaRepository extends JpaRepository<ApiClientJpaEntity, String> {}
