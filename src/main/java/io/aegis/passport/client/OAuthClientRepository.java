package io.aegis.passport.client;

import io.aegis.passport.client.entity.OAuthClient;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface OAuthClientRepository extends JpaRepository<OAuthClient, Long> {

    Optional<OAuthClient> findByClientId(String clientId);

    @org.springframework.data.jpa.repository.Lock(jakarta.persistence.LockModeType.PESSIMISTIC_WRITE)
    @org.springframework.data.jpa.repository.Query("SELECT c FROM OAuthClient c ORDER BY c.id")
    List<OAuthClient> lockPolicies();

    @org.springframework.data.jpa.repository.Query("select max(c.accessTokenTtl) from OAuthClient c")
    Integer maxTokenTtl();
    boolean existsByClientId(String clientId);

    List<OAuthClient> findByOwnerId(Long ownerId);

    List<OAuthClient> findAllByOrderByCreatedAtDesc();
    @org.springframework.data.jpa.repository.Lock(jakarta.persistence.LockModeType.PESSIMISTIC_WRITE)
    @org.springframework.data.jpa.repository.Query("SELECT c FROM OAuthClient c WHERE c.clientId=:clientId")
    java.util.Optional<OAuthClient> findForPolicyUpdate(@org.springframework.data.repository.query.Param("clientId") String clientId);
}
