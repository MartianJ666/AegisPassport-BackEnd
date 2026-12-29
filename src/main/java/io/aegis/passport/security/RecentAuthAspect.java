package io.aegis.passport.security;

import lombok.RequiredArgsConstructor;
import org.aspectj.lang.annotation.*;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.*;

@Aspect
@Component
@RequiredArgsConstructor
@org.springframework.core.annotation.Order(100)
public class RecentAuthAspect {
    private final SessionProofs proofs;
    @Before("@annotation(io.aegis.passport.contracts.RecentAuth)")
    public void recent() {
        var ctx=(ServletRequestAttributes) RequestContextHolder.currentRequestAttributes();
        proofs.require(ctx.getRequest());
    }
}
