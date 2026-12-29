package io.aegis.passport.rbac;

import io.aegis.passport.config.RoleCodeCache;
import java.time.Instant;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Read membership and active grants afresh. Only the immutable ID-to-code dictionary is shared. */
@Service
@RequiredArgsConstructor
@Transactional(readOnly = true)
public class PermissionResolver {
    private final MemberDirectory userRepository;
    private final UserPermissionRepository userPermissionRepository;
    private final PermissionRepository permissions;
    private final RoleCodeCache cache;

    public record Access(Set<String> roles, Set<String> permissions) {
        public Access {
            roles = Set.copyOf(roles);
            permissions = Set.copyOf(permissions);
        }
    }

    @EventListener(ApplicationReadyEvent.class)
    @Order(100)
    public void warmDictionary() {
        if (cache.enabled()) cache.warm(dictionary());
    }

    private Map<Long, String> dictionary() {
        return permissions.dictionary().stream().collect(Collectors.toUnmodifiableMap(
                PermissionRepository.Code::id, PermissionRepository.Code::code));
    }

    public Access resolve(Long userId) {
        var rows = userRepository.currentGrants(userId);
        if (rows.isEmpty()) return new Access(Set.of(), Set.of());
        var roles = new HashSet<String>();
        var ids = new HashSet<Long>();
        for (RoleGrant row : rows) {
            if (row.role() != null) roles.add(row.role());
            if (row.permissionId() != null) ids.add(row.permissionId());
        }
        var codes = new HashSet<String>();
        if (!ids.isEmpty()) {
            var dictionary = cache.get(ids, this::dictionary);
            for (Long id : ids) {
                String code = dictionary.get(id);
                if (code == null) throw new IllegalStateException("Missing permission definition");
                codes.add(code);
            }
        }
        codes.addAll(userPermissionRepository.findValidPermissionCodes(userId, Instant.now()));
        codes.removeIf(PermissionCatalog::isRetired);
        return new Access(roles, codes);
    }

    public Set<String> effectivePermissions(Long userId) {
        return resolve(userId).permissions();
    }

    public Set<String> roleCodes(Long userId) {
        return userRepository.currentGrants(userId).stream().map(RoleGrant::role)
                .filter(java.util.Objects::nonNull).collect(Collectors.toUnmodifiableSet());
    }

    public boolean hasPermission(Long userId, String code) {
        return effectivePermissions(userId).contains(code);
    }

    public boolean hasAnyPermission(Long userId, String... codes) {
        Set<String> held = effectivePermissions(userId);
        for (String c : codes) {
            if (held.contains(c)) {
                return true;
            }
        }
        return false;
    }

    public boolean hasAllPermissions(Long userId, String... codes) {
        Set<String> held = effectivePermissions(userId);
        for (String c : codes) {
            if (!held.contains(c)) {
                return false;
            }
        }
        return true;
    }

    public boolean hasAnyRole(Long userId, String... roleCodes) {
        Set<String> held = roleCodes(userId);
        for (String r : roleCodes) {
            if (held.contains(r)) {
                return true;
            }
        }
        return false;
    }
}
