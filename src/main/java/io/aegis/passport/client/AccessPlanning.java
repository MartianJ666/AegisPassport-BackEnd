package io.aegis.passport.client;

import io.aegis.passport.client.entity.OAuthClient;
import io.aegis.passport.common.exception.*;
import io.aegis.passport.organization.OrganizationRepository;
import io.aegis.passport.rbac.*;
import io.aegis.passport.rbac.entity.Role;
import io.aegis.passport.common.CurrentActor;
import io.aegis.passport.rbac.MemberDirectory;
import io.aegis.passport.rbac.PolicyMember;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class AccessPlanning {
    private final OAuthClientRepository clients;
    private final OrganizationRepository organizations;
    private final MemberDirectory users;
    private final RoleRepository roles;
    private final JdbcTemplate db;
    private final org.springframework.context.ApplicationEventPublisher events;

    public record Entry(String clientId, String name, ClientAccessPolicy.Decision before,
                        ClientAccessPolicy.Decision after, boolean grantRemoved) {}
    public record Plan(Long userId, Long fromOrg, Long toOrg, List<String> beforeRoles,
                       List<String> afterRoles, List<Entry> apps, String version) {}
    public record PolicyChanged(Long userId, String change, List<String> lostClients) {}
    private record Calculation(Plan plan, Set<Role> roles, List<OAuthClient> apps) {}

    @Transactional(readOnly=true)
    public Plan preview(Long id, Long destination, Set<String> groupCodes) {
        PolicyMember u=users.findById(id).orElseThrow(()->BusinessException.of(ErrorCode.USER_NOT_FOUND));
        return compute(u, target(u,destination), groupCodes,false).plan();
    }

    private Long target(PolicyMember u, Long destination) {
        if (destination==null) return u.getOrganizationId();
        if (destination==0) return null;
        if (!organizations.existsById(destination)) throw invalid("组织不存在，请重新选择");
        return destination;
    }
    static BusinessException invalid(String message) {
        return BusinessException.of(ErrorCode.BAD_REQUEST,message);
    }
    static String hash(String input) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(input.getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
    public static void verifyScope(Set<Role> groups,Long org) {
        if (groups.stream().anyMatch(r->r.getOrganizationId()!=null && !r.getOrganizationId().equals(org)))
            throw invalid("所选角色不属于目标组织");
    }

    private Calculation compute(PolicyMember u, Long to, Set<String> codes, boolean lock) {
        boolean moving=!Objects.equals(u.getOrganizationId(),to);
        Set<Role> selected=new LinkedHashSet<>();
        if(codes==null) {
            for(var r:u.getRoles())
                if(r.getOrganizationId()==null || Objects.equals(r.getOrganizationId(),to)) selected.add(r);
            if(selected.isEmpty() && moving)
                selected.add(roles.findByCode("user").orElseThrow(()->BusinessException.of(ErrorCode.ROLE_NOT_FOUND)));
        } else {
            if(codes.isEmpty() || codes.size()>100 || codes.stream().anyMatch(Objects::isNull)) throw invalid("请选择有效的角色");
            selected.addAll(roles.findByCodeIn(codes));
            if(selected.size()!=codes.size()) throw invalid("所选角色已变更");
        }
        verifyScope(selected,to);
        List<String> before=u.getRoles().stream().map(Role::getCode).sorted().toList();
        List<String> after=selected.stream().map(Role::getCode).sorted().toList();
        var apps=lock?clients.lockPolicies():clients.findAll(org.springframework.data.domain.Sort.by("id"));
        var now=Instant.now();
        var rules=new StringBuilder("transfer/v1|").append(u.getId()).append('|').append(u.getOrganizationId())
            .append('|').append(to).append('|').append(u.getUpdatedAt()).append('|').append(before).append('|').append(after)
            .append('|').append(u.isEnabled()).append('|').append(u.isLocked()).append('|').append(u.getBannedUntil());
        selected.stream().sorted(Comparator.comparing(Role::getCode)).forEach(r->rules.append('|').append(r.getId()).append('/').append(r.getUpdatedAt()));
        List<Entry> entries=new ArrayList<>();
        for (var c:apps) {
            Entry item=new Entry(c.getClientId(),c.getClientName(),
                ClientAccessPolicy.decide(c,u,u.getOrganizationId(),before,true,now),
                ClientAccessPolicy.decide(c,u,to,after,!moving,now),
                moving && ClientAccessPolicy.csv(c.getAllowedUsers()).contains(u.getId().toString()));
            entries.add(item);
            rules.append('|').append(c.getId()).append('/').append(c.getUpdatedAt()).append('/').append(item);
        }
        return new Calculation(new Plan(u.getId(),u.getOrganizationId(),to,before,after,entries,hash(rules.toString())),selected,apps);
    }

    @Transactional
    public void update(PolicyMember u, Long destination, Set<String> groups, String expected, boolean requirePreview) {
        Long to=target(u,destination);
        if(Objects.equals(u.getOrganizationId(),to) && groups==null && expected==null) return;
        var calc=compute(u,to,groups,true);
        var plan=calc.plan();
        boolean moving=!Objects.equals(plan.fromOrg(),to);
        if ((expected!=null || requirePreview && moving) && !plan.version().equals(expected))
            throw invalid("预览缺失或权限已变更，请重新预览并确认");
        if (!moving && plan.beforeRoles().equals(plan.afterRoles())) return;
        if (plan.beforeRoles().contains("admin") && !plan.afterRoles().contains("admin")
                && CurrentActor.currentPrincipal().filter(p -> u.getId().equals(p.getId())).isPresent())
            throw invalid("不可移除自己的管理员角色，请由另一位管理员操作");
        if (moving) {
            String id=u.getId().toString();
            for (OAuthClient c:calc.apps()) {
                var allowed=ClientAccessPolicy.csv(c.getAllowedUsers());
                if(!allowed.remove(id))continue;
                c.setAllowedUsers(String.join(",",allowed));
                if(c.getAllowedUserExpirations()!=null) {
                    var expiries=new HashMap<>(c.getAllowedUserExpirations());
                    expiries.remove(id);
                    c.setAllowedUserExpirations(expiries);
                }
            }
            db.update("UPDATE access_review SET status='SUPERSEDED',decided_ms=? WHERE user_id=? AND status='PENDING'",System.currentTimeMillis(),u.getId());
        }
        String name = !moving ? u.getOrgName() : (to == null ? null
                : organizations.findById(to).orElseThrow(() -> invalid("组织已变更")).getName());
        users.applyMembership(u, to, name, calc.roles());
        var id=UUID.randomUUID().toString();
        var changes=plan.apps().stream().filter(e->e.grantRemoved() || !e.before().equals(e.after())).toList();
        var actor=CurrentActor.currentPrincipal().map(p->p.getId()).orElse(null);
        db.update("INSERT INTO access_change(id,user_id,actor_id,from_org,to_org,policy_version,changes,created_ms) VALUES(?,?,?,?,?,?,?,?)",
            id,u.getId(),actor,plan.fromOrg(),to,plan.version(),plan.beforeRoles()+" → "+plan.afterRoles()+" "+changes,System.currentTimeMillis());
        events.publishEvent(new PolicyChanged(u.getId(),id,changes.stream().filter(e->e.before().allowed() && !e.after().allowed()).map(Entry::clientId).toList()));
    }
}
