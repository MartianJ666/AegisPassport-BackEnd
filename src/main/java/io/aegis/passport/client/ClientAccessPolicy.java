package io.aegis.passport.client;

import io.aegis.passport.client.entity.OAuthClient;
import io.aegis.passport.rbac.PolicyMember;
import java.util.*;
import java.util.stream.Collectors;

/** Shared gate for authorize, consent and internal first-party checks. */
public final class ClientAccessPolicy {
    private ClientAccessPolicy() {}
    public static Set<String> csv(String value) {
        if(value==null || value.isBlank()) return new LinkedHashSet<>();
        return Arrays.stream(value.split(",")).map(String::trim).filter(s->!s.isEmpty())
                .collect(Collectors.toCollection(LinkedHashSet::new));
    }
    public static boolean organizationAllowed(OAuthClient client,Long organizationId) {
        String id=organizationId==null?null:organizationId.toString();
        if(id!=null && csv(client.getDeniedOrganizations()).contains(id))return false;
        return !client.isOrganizationRestricted() || (id!=null && csv(client.getAllowedOrganizations()).contains(id));
    }
    public record Decision(boolean allowed, String reason, Long expiresMs) {}

    /** Single precedence order for live checks and hypothetical transfers. */
    public static Decision decide(OAuthClient client, PolicyMember user, Long org,
                                  Collection<String> roles, boolean useGrant, java.time.Instant now) {
        if (user==null || !user.isEnabled()) return new Decision(false,"账号已停用",null);
        if (user.isLocked()) return new Decision(false,"账号已锁定",null);
        if (user.getBannedUntil()!=null && now.isBefore(user.getBannedUntil())) return new Decision(false,"账号封禁中",user.getBannedUntil().toEpochMilli());
        if (client==null || !client.isEnabled()) return new Decision(false,"应用已停用",null);
        String id=String.valueOf(user.getId());
        if(csv(client.getDeniedUsers()).contains(id)) return new Decision(false,"个人禁止",null);
        if(useGrant && individualGrantActive(client,id,now)) {
            var expires=client.getAllowedUserExpirations();
            return new Decision(true,"个人特批",expires==null?null:expires.get(id));
        }
        if(!organizationAllowed(client,org))return new Decision(false,"组织不在准入范围",null);
        Set<String> wanted=csv(client.getAllowedRoles());
        if(wanted.isEmpty())return new Decision(true, client.isOrganizationRestricted()?"组织符合要求":"应用向符合条件的账号开放",null);
        if(roles!=null) for(String role:new TreeSet<>(roles))
            if(wanted.stream().anyMatch(role::equalsIgnoreCase)) return new Decision(true,"匹配角色 "+role,null);
        return new Decision(false,"缺少应用所需角色",null);
    }
    public static boolean allowed(OAuthClient client,PolicyMember user,Collection<String> roles) {
        return decide(client,user,user==null?null:user.getOrganizationId(),roles,true,java.time.Instant.now()).allowed();
    }
    public static boolean allowed(OAuthClient client,PolicyMember user) {
        return allowed(client,user,user==null || user.getRoles()==null?Set.of():user.getRoles().stream().map(r->r.getCode()).toList());
    }
    public static boolean individualGrantActive(OAuthClient client,String userId,java.time.Instant now) {
        if(!csv(client.getAllowedUsers()).contains(userId))return false;
        if(client.getAllowedUserExpirations()==null || !client.getAllowedUserExpirations().containsKey(userId))return true;
        Long expires=client.getAllowedUserExpirations().get(userId);
        return expires!=null && expires>now.toEpochMilli();
    }
}
