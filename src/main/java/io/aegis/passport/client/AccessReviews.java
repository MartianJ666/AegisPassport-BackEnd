package io.aegis.passport.client;

import io.aegis.passport.common.exception.*;
import io.aegis.passport.common.CurrentActor;
import io.aegis.passport.rbac.MemberDirectory;
import java.time.Instant;
import java.util.*;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class AccessReviews {
    private final JdbcTemplate db;
    private final MemberDirectory users;
    private final OAuthClientRepository clients;
    private final AdminAppAccessService grants;
    public record Review(String id, Long userId, String clientId, Long requester, Long reviewer,
                         String reason, int hours, String status, long requestedMs, Long expiresMs) {}
    private String snapshot(long userId, String app) {
        var u=users.lockById(userId).orElseThrow(()->BusinessException.of(ErrorCode.USER_NOT_FOUND));
        var c=clients.findForPolicyUpdate(app).orElseThrow(()->BusinessException.of(ErrorCode.CLIENT_NOT_FOUND));
        if (!c.isEnabled() || !u.isEnabled() || u.isLocked() || u.isBanned() ||
            ClientAccessPolicy.csv(c.getDeniedUsers()).contains(String.valueOf(userId)))
            throw AccessPlanning.invalid("请先处理账号状态、应用停用或个人禁止");
        return AccessPlanning.hash(u.getId()+"|"+u.getOrganizationId()+"|"+u.getRoles().stream().map(r->r.getCode()).sorted().toList()
            +"|"+c.getId()+"|"+c.getUpdatedAt()+"|"+c.getAllowedRoles()+"|"+c.getAllowedUsers()+"|"+c.getDeniedUsers());
    }
    @Transactional
    public String request(long userId, String app, int hours, String reason) {
        if(hours<1 || hours>8760 || reason==null || reason.strip().isEmpty() || reason.length()>240)
            throw AccessPlanning.invalid("请输入 1 至 8760 小时和申请理由");
        var version=snapshot(userId,app);
        long now=System.currentTimeMillis();
        if (db.queryForObject("SELECT COUNT(*) FROM access_review WHERE user_id=? AND client_id=? AND status='PENDING' AND created_ms>?",
                Long.class,userId,app,now-86400000)>0)throw AccessPlanning.invalid("该应用已存在待审批的申请");
        String id=UUID.randomUUID().toString();
        db.update("INSERT INTO access_review(id,user_id,client_id,requested_by,hours_valid,reason,policy_version,status,created_ms) VALUES(?,?,?,?,?,?,?,'PENDING',?)",
                id,userId,app,CurrentActor.currentUserId(),hours,reason.strip(),version,now);
        return id;
    }
    @Transactional
    public void decide(String id, boolean approve) {
        Long actor=CurrentActor.currentUserId();
        var rows=db.queryForList("SELECT * FROM access_review WHERE id=? AND status='PENDING'",id);
        if(rows.size()!=1)throw AccessPlanning.invalid("申请不存在或已处理");
        var r=rows.getFirst();
        long uid=((Number)r.get("user_id")).longValue();
        if(actor==uid || actor.equals(r.get("requested_by")))throw BusinessException.of(ErrorCode.FORBIDDEN,"申请人和受益人不能审批此申请");
        String app=(String)r.get("client_id");
        int hours=((Number)r.get("hours_valid")).intValue();
        long now=System.currentTimeMillis();
        if(approve && (now-((Number)r.get("created_ms")).longValue()>=86400000 || !snapshot(uid,app).equals(r.get("policy_version"))))
            throw AccessPlanning.invalid("申请已过期或策略已变化，需重新申请");
        if(db.update("UPDATE access_review SET status=?,approved_by=?,decided_ms=? WHERE id=? AND status='PENDING'",
                approve?"APPROVED":"REJECTED",actor,now,id)!=1)throw AccessPlanning.invalid("申请状态已变更");
        if(approve) {
            Instant until=grants.set(uid,app,"allow",hours).expiresAt();
            db.update("UPDATE access_review SET expires_ms=? WHERE id=?",until.toEpochMilli(),id);
        }
    }
    public List<Review> recent() {
        return db.query("SELECT * FROM access_review ORDER BY created_ms DESC LIMIT 100",(rs,n)->{
            long at=rs.getLong("created_ms");
            String state=rs.getString("status");
            Long expiry=rs.getObject("expires_ms",Long.class);
            if(("PENDING".equals(state) && at+86400000<=System.currentTimeMillis()) ||
                    ("APPROVED".equals(state) && expiry!=null && expiry<=System.currentTimeMillis()))state="EXPIRED";
            return new Review(rs.getString("id"),rs.getLong("user_id"),rs.getString("client_id"),
                    rs.getLong("requested_by"),rs.getObject("approved_by",Long.class),rs.getString("reason"),
                    rs.getInt("hours_valid"),state,at,expiry);
        });
    }
}
