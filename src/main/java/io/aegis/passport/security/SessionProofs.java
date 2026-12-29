package io.aegis.passport.security;

import io.aegis.passport.common.exception.*;
import io.aegis.passport.session.SessionService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class SessionProofs implements io.aegis.passport.contracts.EnrollmentStatus {
    private final JdbcTemplate db;
    @Value("${passport.step-up.enabled:true}") private boolean enabled;
    @Value("${passport.passkeys.enabled:true}") private boolean passkeys;
    public static String handle(long uid){return "passport-"+uid;}
    public boolean enabled(){return passkeys;}
    public boolean enrolled(long uid) {
        return db.queryForObject("""
            SELECT COUNT(*) FROM user_credentials c JOIN user_entities u ON u.id=c.user_entity_user_id
            WHERE u.name=?
            """,Long.class,handle(uid))>0;
    }
    public boolean needsSecondFactor(long uid,String sid) {
        if(!passkeys)return false;
        return db.queryForObject("""
            SELECT COUNT(*) FROM user_credentials c JOIN user_entities u ON u.id=c.user_entity_user_id
            WHERE u.name=? AND NOT EXISTS (SELECT 1 FROM session_proof
            WHERE user_id=? AND session_id=? AND method IN ('PASSKEY','RECOVERY'))
            """,Long.class,handle(uid),uid,sid)>0;
    }
    public boolean fresh(long uid,String sid) {
        return sid!=null && db.queryForObject("SELECT COUNT(*) FROM session_proof WHERE user_id=? AND session_id=? AND verified_ms>=?",
                Long.class,uid,sid,System.currentTimeMillis()-300000)>0 && !needsSecondFactor(uid,sid);
    }
    public void require(HttpServletRequest req) {
        if (enabled) requireVerified(req);
    }
    public void requireVerified(HttpServletRequest req) {
        if(!fresh(SecurityUtils.currentUserId(),SessionService.sessionId(req)))
            throw BusinessException.of(ErrorCode.RECENT_AUTH_REQUIRED);
    }
    @Transactional
    public void mark(long uid,String sid,String method) {
        if(sid==null)throw BusinessException.of(ErrorCode.UNAUTHORIZED);
        db.update("DELETE FROM session_proof WHERE session_id=?",sid);
        db.update("INSERT INTO session_proof(session_id,user_id,method,verified_ms) VALUES(?,?,?,?)",sid,uid,method,System.currentTimeMillis());
    }
    @Scheduled(initialDelay=600000,fixedDelay=86400000)
    public void removeOld(){db.update("DELETE FROM session_proof WHERE verified_ms<?",System.currentTimeMillis()-8*86400000L);}
}
