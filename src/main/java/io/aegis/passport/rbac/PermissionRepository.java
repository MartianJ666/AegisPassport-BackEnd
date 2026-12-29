package io.aegis.passport.rbac;

import io.aegis.passport.rbac.entity.Permission;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

public interface PermissionRepository extends JpaRepository<Permission, Long> {
    record Code(Long id, String code) {}

    @Query("select p.id, p.code from Permission p")
    List<Code> dictionary();

    Optional<Permission> findByCode(String code);

    boolean existsByCode(String code);
}
