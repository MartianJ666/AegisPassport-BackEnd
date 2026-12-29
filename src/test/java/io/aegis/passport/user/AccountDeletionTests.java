package io.aegis.passport.user;

import static org.mockito.Mockito.*;

import io.aegis.passport.contracts.OAuthGrantRevocation;
import io.aegis.passport.contracts.PrincipalConsents;
import io.aegis.passport.contracts.PrincipalLinks;
import io.aegis.passport.user.entity.User;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class AccountDeletionTests {
    @Test void deletingAccountsStillCleansUpThenDeletesOnlyOtherUsers() {
        var users = mock(UserRepository.class);
        var lifecycle = mock(AccountLifecycle.class);
        var consents = mock(PrincipalConsents.class);
        var links = mock(PrincipalLinks.class);
        var tokens = mock(OAuthGrantRevocation.class);
        var service = new UserService(users, null, lifecycle, null, null, null, null, null,
                null, null, consents, links, tokens);
        var operator = User.builder().id(1L).username("operator").build();
        var member = User.builder().id(2L).username("fixture").build();
        when(users.findById(1L)).thenReturn(Optional.of(operator));
        when(users.findById(2L)).thenReturn(Optional.of(member));
        service.batchDelete(List.of(1L, 2L, 3L), "operator");
        var order = inOrder(lifecycle, consents, links, tokens, users);
        order.verify(lifecycle).beforeDelete(member);
        order.verify(consents).forget("fixture");
        order.verify(links).forget("fixture");
        order.verify(tokens).revokeByPrincipal("fixture", null);
        order.verify(users).delete(member);
        verify(lifecycle, never()).beforeDelete(operator);
        verify(users, never()).delete(operator);
    }
}
