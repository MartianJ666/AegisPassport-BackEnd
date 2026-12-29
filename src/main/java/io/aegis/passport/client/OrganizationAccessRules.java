package io.aegis.passport.client;

import io.aegis.passport.client.entity.OAuthClient;
import io.aegis.passport.common.exception.BusinessException;
import io.aegis.passport.common.exception.ErrorCode;
import java.util.*;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/** Updates application-owned allow/deny lists in the organization transaction. */
@Service
@RequiredArgsConstructor
public class OrganizationAccessRules {
    private final OAuthClientRepository clients;

    @Transactional(propagation = Propagation.MANDATORY)
    public void setApps(Long id, Map<String,Boolean> changes) {
        if(changes==null || changes.size()>200 || changes.values().stream().anyMatch(Objects::isNull))throw BusinessException.of(ErrorCode.BAD_REQUEST,"应用访问设置无效");
        for(var entry:new TreeMap<>(changes).entrySet()) {
            OAuthClient c=clients.findForPolicyUpdate(entry.getKey()).orElseThrow(()->BusinessException.of(ErrorCode.CLIENT_NOT_FOUND));
            Set<String> allowed=ClientAccessPolicy.csv(c.getAllowedOrganizations()),denied=ClientAccessPolicy.csv(c.getDeniedOrganizations());
            String value=id.toString();
            if(entry.getValue()){denied.remove(value);if(c.isOrganizationRestricted())allowed.add(value);}
            else {allowed.remove(value);denied.add(value);}
            String a=String.join(",",allowed),d=String.join(",",denied);
            if(a.length()>1000||d.length()>1000)throw BusinessException.of(ErrorCode.BAD_REQUEST,"组织规则数量超过限制，请在应用中调整组织范围");
            c.setAllowedOrganizations(a);c.setDeniedOrganizations(d);clients.save(c);
        }
    }
}
