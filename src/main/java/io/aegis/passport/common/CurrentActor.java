package io.aegis.passport.common;

import io.aegis.passport.contracts.Actor;
import io.aegis.passport.common.exception.BusinessException;
import io.aegis.passport.common.exception.ErrorCode;
import java.util.Optional;
import org.springframework.security.core.context.SecurityContextHolder;

public final class CurrentActor {
    private CurrentActor() {}

    public static Optional<Actor> currentPrincipal() {
        var auth = SecurityContextHolder.getContext().getAuthentication();
        return auth != null && auth.getPrincipal() instanceof Actor actor ? Optional.of(actor) : Optional.empty();
    }
    public static Long currentUserId() {
        return currentPrincipal().map(Actor::getId).orElseThrow(() -> BusinessException.of(ErrorCode.UNAUTHORIZED));
    }
    public static String currentUsername() {
        return currentPrincipal().map(Actor::getUsername).orElse(null);
    }
}
