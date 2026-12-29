package io.aegis.passport.rbac;

import io.aegis.passport.rbac.entity.Role;
import java.time.Instant;
import java.util.Set;

/** Minimum member state needed to compute a policy or a transfer preview. */
public interface PolicyMember {
    Long getId();
    Long getOrganizationId();
    String getOrgName();
    Instant getUpdatedAt();
    Instant getBannedUntil();
    boolean isBanned();
    boolean isEnabled();
    boolean isLocked();
    Set<Role> getRoles();
}
