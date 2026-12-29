package io.aegis.passport.rbac;

import io.aegis.passport.rbac.entity.Role;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/** Synchronous account operations required by the policy module. */
public interface MemberDirectory {
    List<RoleGrant> currentGrants(Long userId);
    Optional<PolicyMember> findById(Long id);
    Optional<PolicyMember> lockById(Long id);
    Optional<PolicyMember> findByUsername(String username);
    long countByOrganizationId(Long id);
    long countByRoles_Code(String role);
    List<MemberProfile> inRole(String role);
    List<MemberProfile> inOrganization(Long id);
    void renameOrganization(Long id, String name);
    void applyMembership(PolicyMember member, Long destination, String name, Set<Role> groups);
}
