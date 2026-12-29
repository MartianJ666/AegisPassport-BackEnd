package io.aegis.passport.session;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import io.aegis.passport.systemconfig.SystemConfigService;
import io.aegis.passport.user.UserRepository;
import io.aegis.passport.user.entity.User;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.mock.web.MockHttpServletRequest;

class SessionRevocationTests {
    private final AuthSessionRepository repo = mock(AuthSessionRepository.class);
    private final UserRepository users = mock(UserRepository.class);
    private final SystemConfigService config = mock(SystemConfigService.class);
    private final ApplicationEventPublisher events = mock(ApplicationEventPublisher.class);
    private final SessionService sessions = new SessionService(repo, users, config, events);
    private final User member = User.builder().id(8L).username("fixture").build();
    private final MockHttpServletRequest request = new MockHttpServletRequest();

    @BeforeEach
    void setup() {
        when(users.lockById(member.getId())).thenReturn(Optional.of(member));
        when(repo.save(any(AuthSession.class))).thenAnswer(call -> call.getArgument(0));
    }

    @Test
    void singleDeviceLoginRevokesOnlyLiveOldSessionsBeforeIssuingReplacement() {
        Instant now = Instant.now();
        var old = AuthSession.builder().id("old").user(member).expiresAt(now.plusSeconds(600)).build();
        var expired = AuthSession.builder().id("expired").user(member).expiresAt(now.minusSeconds(1)).build();
        var revoked = AuthSession.builder().id("revoked").user(member).expiresAt(now.plusSeconds(600))
                .revokedAt(now.minusSeconds(1)).build();
        when(config.allowMultipleDevices()).thenReturn(false);
        when(repo.findByUser_IdOrderByLastSeenAtDesc(8L)).thenReturn(List.of(old, expired, revoked));
        when(repo.revokeActiveForUserExcept(eq(8L), anyString(), any(Instant.class),
                eq("SINGLE_DEVICE_LOGIN"), eq("fixture"))).thenReturn(1);

        var next = sessions.create(member, request, "PASSWORD");

        var order = inOrder(users, repo, events);
        order.verify(users).lockById(8L);
        order.verify(repo).revokeActiveForUserExcept(eq(8L), anyString(), eq(next.getCreatedAt()),
                eq("SINGLE_DEVICE_LOGIN"), eq("fixture"));
        order.verify(events).publishEvent(new SessionService.RevokedSessions(List.of("old")));
        order.verify(repo).save(next);
        verifyNoMoreInteractions(events);
        assertEquals(next.getId(), SessionService.sessionId(request));
        assertEquals(next.getId(), request.getSession().getAttribute(SessionService.SESSION_ATTRIBUTE));
    }

    @Test
    void multiDeviceLoginLeavesExistingGrantsAlone() {
        when(config.allowMultipleDevices()).thenReturn(true);
        var next = sessions.create(member, request, "PASSWORD");
        verify(repo).save(next);
        verifyNoMoreInteractions(repo, events);
    }
}
