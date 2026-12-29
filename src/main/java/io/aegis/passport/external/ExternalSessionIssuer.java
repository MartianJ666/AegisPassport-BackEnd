package io.aegis.passport.external;

import io.aegis.passport.user.entity.User;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/** Issue a fresh, device-bound session once the provider identity is resolved. */
@FunctionalInterface
public interface ExternalSessionIssuer {
    String issue(User user, HttpServletRequest request, HttpServletResponse response);
}
