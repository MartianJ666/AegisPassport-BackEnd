package io.aegis.passport.user;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import io.aegis.passport.rbac.entity.Role;
import io.aegis.passport.user.dto.UserDtos.UserView;
import io.aegis.passport.user.entity.User;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

class AccountDirectoryTests {
    @Test
    void organizationAndRoleQueriesReturnTheSamePublicFieldsAsAnAccountView() {
        var users = mock(UserRepository.class);
        var directory = new AccountDirectory(users);
        var role = Role.builder().code("member").name("Member").build();
        var member = User.builder().id(42L).username("fixture").nickname("Member")
                .organizationId(9L).orgName("Lab").roles(Set.of(role)).primaryRole("member")
                .email("user@example.invalid").emailVerified(true).lastLoginAt(Instant.now())
                .password("fixture-hash").accessVersion(12L).build();
        when(users.findByOrganizationId(9L)).thenReturn(List.of(member));
        when(users.findByRoles_Code("member")).thenReturn(List.of(member));
        var mapper = new ObjectMapper();
        var expected = mapper.valueToTree(UserView.from(member));
        for (var result : List.of(directory.inOrganization(9L), directory.inRole("member"))) {
            assertEquals(1, result.size());
            var record = result.getFirst();
            assertEquals(Set.of("member"), record.getRoles());
            assertEquals(9L, record.getOrganizationId());
            assertTrue(record.isEmailVerified());
            var json = mapper.valueToTree(record);
            assertEquals(expected, json);
            assertFalse(json.has("password") || json.has("accessVersion"));
        }
    }
}
