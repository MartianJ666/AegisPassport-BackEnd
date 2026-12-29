package io.aegis.passport.user;

import io.aegis.passport.contracts.PersonalKeyRetirement;
import io.aegis.passport.client.AccessPlanning;
import io.aegis.passport.client.AdminAppAccessService;
import io.aegis.passport.client.ClientAccessLifecycle;
import io.aegis.passport.contracts.IssuedTokenDeadline;
import io.aegis.passport.contracts.PrincipalConsents;
import io.aegis.passport.common.exception.*;
import io.aegis.passport.contracts.RevocationReceipts;
import io.aegis.passport.common.CurrentActor;
import io.aegis.passport.contracts.AccountSessions;
import io.aegis.passport.user.entity.User;
import java.util.*;
import lombok.RequiredArgsConstructor;
import org.springframework.context.event.EventListener;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class AccountLifecycle {
    private final UserRepository users;
    private final ClientAccessLifecycle clients;
    private final PrincipalConsents consents;
    private final AccountSessions sessions;
    private final PersonalKeyRetirement keys;
    private final RevocationReceipts receipts;
    private final io.aegis.passport.contracts.OAuthGrantRevocation grants;
    private final JdbcTemplate db;
    private final IssuedTokenDeadline issuance;

    private static Long actor() {
        return CurrentActor.currentPrincipal().map(p->p.getId()).orElse(null);
    }
    private void logout(User u, String reason) {
        sessions.revokeAccount(u.getId(),CurrentActor.currentUsername(),reason);
        grants.revokeByPrincipal(u.getUsername(),null);
    }
    private long version(User u) {
        u.setAccessVersion(Math.addExact(1L,u.getAccessVersion()));
        return u.getAccessVersion();
    }
    /**
     * Carry unresolved work onto the new account revision without dropping any deadline.
     * Never send a blanket revoke to an application the member may now legitimately use.
     */
    private void reconcile(User user,String event,Collection<String> lost,
                           boolean invalidateGrants,List<? extends RevocationReceipts.Pending> previous) {
        Long uid=user.getId();
        long revision=user.getAccessVersion();
        long until=invalidateGrants?issuance.waitUntil(uid):0;
        var enabledApps=receipts.downstreamApps();
        var checks=new LinkedHashSet<>(enabledApps);
        checks.retainAll(lost);
        for(var job:previous) {
            if("offline-jwt".equals(job.app())) {
                if(job.waitUntilMs()==null)throw new IllegalStateException("Missing access-token deadline");
                until=Math.max(until,job.waitUntilMs());
            } else if(!"passport".equals(job.app())) {
                // Changing adapter configuration must never erase an outstanding check.
                checks.add(job.app());
            } else continue;
            receipts.supersede(job,revision);
        }
        if(until>0)receipts.schedule(event,"offline-jwt",until);
        for(String app:checks) {
            if(!enabledApps.contains(app)) {
                receipts.manual(event,app,"应用已停用自动核对，请复核先前的撤权记录和当前权限");
            } else if(user.isEnabled() && clients.permitted(app,user)) {
                receipts.manual(event,app,"当前准入已恢复，请核验旧凭据失效及最终权限，保留当前获批的访问");
            } else receipts.schedule(event,app,null);
        }
    }
    @Transactional
    public String setEnabled(Long id,boolean enabled) {
        User u=users.lockById(id).orElseThrow(()->BusinessException.of(ErrorCode.USER_NOT_FOUND));
        if(!enabled && id.equals(actor()))throw BusinessException.of(ErrorCode.BAD_REQUEST,"不可停用自己的账号");
        if(u.isEnabled()==enabled && (enabled || receipts.hasDeparture(id)))return receipts.lastChange(id);
        long rev=version(u);
        u.setEnabled(enabled);
        String event=receipts.begin(id,actor(),rev,enabled?"RESTORE":"DISABLE");
        if(enabled) {
            reconcile(u,event,List.of(),false,receipts.outstanding(id));
            receipts.confirmed(event,"passport","按现行规则恢复登录，旧会话和个人密钥保持失效");
            return event;
        }
        keys.retirePersonal(id);
        logout(u,"ACCOUNT_DISABLED");
        consents.forget(u.getUsername());
        clients.revokePersonalGrants(id);
        receipts.confirmed(event,"passport","已停用账号，注销设备、刷新凭据和个人密钥");
        reconcile(u,event,receipts.downstreamApps(),true,receipts.outstanding(id));
        return event;
    }
    @EventListener
    @Transactional
    public void changed(AccessPlanning.PolicyChanged change) {
        User u=users.lockById(change.userId()).orElseThrow();
        long rev=version(u);
        logout(u,"ACCESS_CHANGED");
        var event=receipts.begin(u.getId(),actor(),rev,"POLICY");
        receipts.confirmed(event,"passport","权限已重算，原登录与授权已撤销");
        reconcile(u,event,change.lostClients(),true,receipts.outstanding(u.getId()));
    }
    @EventListener
    @Transactional
    public void restored(AdminAppAccessService.AccessRestored grant) {
        if("passport".equals(grant.clientId()) || "offline-jwt".equals(grant.clientId()))return;
        var user=users.lockById(grant.userId()).orElseThrow();
        var pending=receipts.outstanding(user.getId());
        if(pending.stream().noneMatch(j->j.app().equals(grant.clientId())))return;
        long revision=version(user);
        var event=receipts.begin(user.getId(),actor(),revision,"POLICY");
        logout(user,"ACCESS_CHANGED");
        receipts.confirmed(event,"passport","已按现行规则重新计算准入，原登录与授权已撤销");
        reconcile(user,event,List.of(),true,pending);
    }
    @Transactional
    public void beforeDelete(User u) {
        Boolean enabled=db.queryForObject("SELECT enabled FROM users WHERE id=? FOR UPDATE",Boolean.class,u.getId());
        if(!Boolean.FALSE.equals(enabled) || !receipts.hasDeparture(u.getId()) || receipts.hasUnfinished(u.getId()))
            throw BusinessException.of(ErrorCode.BAD_REQUEST,"请先停用账号并完成撤权回执核对");
    }
}
