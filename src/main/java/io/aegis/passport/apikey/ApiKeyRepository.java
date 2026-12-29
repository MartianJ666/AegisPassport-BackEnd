package io.aegis.passport.apikey;

import io.aegis.passport.apikey.entity.ApiKey;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ApiKeyRepository extends JpaRepository<ApiKey, Long> {

    @org.springframework.data.jpa.repository.Lock(jakarta.persistence.LockModeType.PESSIMISTIC_WRITE)
    @org.springframework.data.jpa.repository.Query("select k from ApiKey k where k.id=:id")
    Optional<ApiKey> lockById(@org.springframework.data.repository.query.Param("id") Long id);

    @org.springframework.data.jpa.repository.Lock(jakarta.persistence.LockModeType.PESSIMISTIC_WRITE)
    @org.springframework.data.jpa.repository.Query("select k from ApiKey k where k.owner.id=:ownerId order by k.id")
    List<ApiKey> lockByOwner(@org.springframework.data.repository.query.Param("ownerId") Long ownerId);

    Optional<ApiKey> findByApiKey(String apiKey);

    List<ApiKey> findByOwnerIdOrderByCreatedAtDesc(Long ownerId);

    Optional<ApiKey> findByIdAndOwnerId(Long id, Long ownerId);

    @EntityGraph(attributePaths = "owner")
    List<ApiKey> findAllByOrderByCreatedAtDesc();
}
