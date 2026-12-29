package io.aegis.passport.rbac;

import io.aegis.passport.config.RoleCodeCache;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataAccessResourceFailureException;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class LivePermissionTests {
    private final MemberDirectory members = mock(MemberDirectory.class);
    private final UserPermissionRepository direct = mock(UserPermissionRepository.class);
    private final PermissionRepository permissions = mock(PermissionRepository.class);
    private final RoleCodeCache cache = mock(RoleCodeCache.class);
    private final PermissionResolver resolver = new PermissionResolver(members, direct, permissions, cache);

    @Test void resolveCombinesRolesAndOnlyLiveGrantsWithoutLoadingTheCatalogOnHit() {
        when(members.currentGrants(7L)).thenReturn(List.of(
            new RoleGrant("custom", 3L), new RoleGrant("custom", 4L),
            new RoleGrant("other", 3L), new RoleGrant("no_access", null)));
        when(cache.get(eq(Set.of(3L, 4L)), any())).thenReturn(Map.of(
            3L, "role:read", 4L, "organization:read", 5L, "role:write"));
        when(direct.findValidPermissionCodes(eq(7L), any())).thenReturn(List.of("client:read", "announcement:write"));
        var current = resolver.resolve(7L);
        assertEquals(Set.of("custom", "other", "no_access"), current.roles());
        assertEquals(Set.of("role:read", "organization:read", "client:read", "announcement:write"), current.permissions());
        assertThrows(UnsupportedOperationException.class, () -> current.roles().add("extra"));
        verify(members, only()).currentGrants(7L);
        verify(direct, only()).findValidPermissionCodes(eq(7L), any());
        verifyNoInteractions(permissions);
    }

    @Test void removeRoleAndExpireDirectGrantsWithoutWaitingForRedis() {
        when(members.currentGrants(7L)).thenReturn(List.of(new RoleGrant("custom", 3L)))
                .thenReturn(List.of(new RoleGrant("custom", null)))
                .thenReturn(List.of(new RoleGrant(null, null)))
                .thenReturn(List.of());
        when(cache.get(eq(Set.of(3L)), any())).thenReturn(Map.of(3L, "role:read"));
        when(direct.findValidPermissionCodes(eq(7L), any()))
                .thenReturn(List.of("client:read")).thenReturn(List.of())
                .thenReturn(List.of("user:read"));
        assertEquals(Set.of("role:read", "client:read"), resolver.resolve(7L).permissions());
        assertEquals(new PermissionResolver.Access(Set.of("custom"), Set.of()), resolver.resolve(7L));
        assertEquals(new PermissionResolver.Access(Set.of(), Set.of("user:read")), resolver.resolve(7L));
        assertEquals(new PermissionResolver.Access(Set.of(), Set.of()), resolver.resolve(7L));
        verify(cache, only()).get(eq(Set.of(3L)), any());
        verify(direct, times(3)).findValidPermissionCodes(eq(7L), any());
    }

    @Test void roleOnlyQueryNeverLoadsADictionaryOrDirectGrants() {
        when(members.currentGrants(7L)).thenReturn(List.of(new RoleGrant("a", null),
                new RoleGrant("b", 2L), new RoleGrant("b", 3L)));
        assertEquals(Set.of("a", "b"), resolver.roleCodes(7L));
        verifyNoInteractions(cache, permissions, direct);
    }

    @Test void databaseFailureCannotBeReplacedByPreviousAuthorities() {
        when(members.currentGrants(7L)).thenReturn(List.of(new RoleGrant("custom", 3L)))
                .thenThrow(new DataAccessResourceFailureException("fixture"));
        when(cache.get(eq(Set.of(3L)), any())).thenReturn(Map.of(3L, "role:read"));
        when(direct.findValidPermissionCodes(eq(7L), any()))
                .thenThrow(new DataAccessResourceFailureException("fixture"));
        assertThrows(DataAccessResourceFailureException.class, () -> resolver.resolve(7L));
        assertThrows(DataAccessResourceFailureException.class, () -> resolver.resolve(7L));
        verify(cache, only()).get(eq(Set.of(3L)), any());
    }

    @Test void unresolvedDefinitionRejectsTheWholeResolution() {
        when(members.currentGrants(7L)).thenReturn(List.of(new RoleGrant("custom", 8L)));
        when(cache.get(eq(Set.of(8L)), any())).thenReturn(Map.of(3L, "role:read"));
        assertThrows(IllegalStateException.class, () -> resolver.resolve(7L));
        verifyNoInteractions(direct);
    }
}
