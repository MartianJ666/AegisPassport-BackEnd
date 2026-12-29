package io.aegis.passport.security;

import io.aegis.passport.email.EmailService;
import io.aegis.passport.user.entity.User;
import io.aegis.passport.user.UserRepository;
import java.util.*;
import lombok.RequiredArgsConstructor;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.event.TransactionalEventListener;

@Service
@RequiredArgsConstructor
public class IdentityNotices implements io.aegis.passport.user.AccountNotifications {
    private final JdbcTemplate db;
    private final UserRepository users;
    private final ApplicationEventPublisher events;
    private final EmailService email;
    @org.springframework.context.event.EventListener
    public void reset(PasswordReset event){notifyAccount(event.id(),"管理员已重置登录密码，所有设备已退出");}
    private record Dispatch(String id,String to,String kind) {
        @Override public String toString(){return "Identity notification [protected]";}
    }
    @Transactional
    public void notifyAccount(long id,String kind) {
        var u=users.findById(id).orElse(null);
        if(u!=null)notifyTrusted(u,kind);
    }
    public void notifyTrusted(User u,String kind) {
        String event=UUID.randomUUID().toString();
        boolean trusted=u.isEmailVerified() && u.getEmail()!=null && !u.getEmail().isBlank();
        db.update("INSERT INTO identity_notice(id,user_id,kind,at_ms,mail_state) VALUES(?,?,?,?,?)",
                event,u.getId(),kind,System.currentTimeMillis(),trusted ? "PENDING" : "LOCAL_ONLY");
        // Use the verified address at the instant of the change, never a replacement address.
        if(trusted)events.publishEvent(new Dispatch(event,u.getEmail(),kind));
    }
    @Async
    @TransactionalEventListener
    public void deliver(Dispatch notice) {
        String state;
        try {
            if(!email.isEnabled()) state="UNAVAILABLE";
            else state=email.sendIdentityNotice(notice.to(),notice.kind()) ? "SENT" : "FAILED";
        } catch (RuntimeException unavailable) {state="FAILED";}
        db.update("UPDATE identity_notice SET mail_state=?,delivered=? WHERE id=? AND mail_state='PENDING'",
                state,"SENT".equals(state),notice.id());
    }
    public List<Map<String,Object>> list(Long uid) {
        return db.queryForList("SELECT kind,at_ms,delivered,mail_state FROM identity_notice WHERE user_id=? ORDER BY at_ms DESC LIMIT 15",uid);
    }
}
