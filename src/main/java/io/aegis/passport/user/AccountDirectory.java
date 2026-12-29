package io.aegis.passport.user;

import io.aegis.passport.rbac.MemberDirectory;
import io.aegis.passport.rbac.MemberProfile;
import io.aegis.passport.rbac.PolicyMember;
import io.aegis.passport.rbac.RoleGrant;
import io.aegis.passport.rbac.entity.Role;
import io.aegis.passport.user.dto.UserDtos.UserView;
import io.aegis.passport.user.entity.User;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/** Keeps persistence, member writes and profile conversion inside the account boundary. */
@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class AccountDirectory implements MemberDirectory {
    private final UserRepository users;

    public List<RoleGrant> currentGrants(Long userId) { return users.currentGrants(userId); }
    public Optional<PolicyMember> findById(Long id) { return users.findById(id).map(u -> u); }
    public Optional<PolicyMember> findByUsername(String name) { return users.findByUsername(name).map(u -> u); }
    public long countByOrganizationId(Long id) { return users.countByOrganizationId(id); }
    public long countByRoles_Code(String role) { return users.countByRoles_Code(role); }

    public List<MemberProfile> inRole(String role) {
        return users.findByRoles_Code(role).stream().<MemberProfile>map(UserView::from).toList();
    }
    public List<MemberProfile> inOrganization(Long id) {
        return users.findByOrganizationId(id).stream().<MemberProfile>map(UserView::from).toList();
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public Optional<PolicyMember> lockById(Long id) { return users.lockById(id).map(u -> u); }

    @Transactional(propagation = Propagation.MANDATORY)
    public void renameOrganization(Long id, String name) { users.renameOrganization(id, name); }

    @Transactional(propagation = Propagation.MANDATORY)
    public void applyMembership(PolicyMember member, Long destination, String name, Set<Role> groups) {
        if (!(member instanceof User account)) throw new IllegalArgumentException("Expected a locked member account");
        account.applyMembership(destination, name, groups);
    }
}
