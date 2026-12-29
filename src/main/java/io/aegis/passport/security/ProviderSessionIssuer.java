package io.aegis.passport.security;

import io.aegis.passport.external.ExternalSessionIssuer;
import io.aegis.passport.rbac.PermissionResolver;
import io.aegis.passport.session.SessionService;
import io.aegis.passport.user.UserService;
import io.aegis.passport.user.entity.User;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class ProviderSessionIssuer implements ExternalSessionIssuer {
    private final SessionService sessionService;
    private final PermissionResolver permissionResolver;
    private final JwtTokenProvider jwtTokenProvider;
    private final UserService userService;

    @Transactional(propagation = Propagation.MANDATORY)
    public String issue(User user, HttpServletRequest request, HttpServletResponse response) {
        var deviceSession = sessionService.create(user, request, "EXTERNAL");
        var access = permissionResolver.resolve(user.getId());
        var principal = new PassportUserPrincipal(user, access.roles(), access.permissions());
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(principal, null, principal.getAuthorities()));
        HttpSession session = request.getSession(true);
        request.changeSessionId();
        session.setAttribute("SPRING_SECURITY_CONTEXT", SecurityContextHolder.getContext());
        String token = jwtTokenProvider.generate(user.getId(), user.getUsername(), deviceSession.getId());
        Cookie cookie = new Cookie("__Host-passport-token", token);
        cookie.setPath("/");
        cookie.setSecure(true);
        cookie.setHttpOnly(true);
        cookie.setMaxAge(7 * 24 * 3600);
        cookie.setAttribute("SameSite", "Lax");
        response.addCookie(cookie);
        userService.recordLogin(user.getUsername());
        return token;
    }
}
