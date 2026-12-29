package io.aegis.passport.organization;

import io.aegis.passport.organization.entity.Organization;
import io.aegis.passport.client.*;
import io.aegis.passport.client.entity.OAuthClient;
import io.aegis.passport.common.exception.*;
import io.aegis.passport.rbac.MemberDirectory;
import io.aegis.passport.rbac.MemberProfile;
import java.util.*;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service @RequiredArgsConstructor
public class OrganizationService {
    private final OrganizationRepository organizations;
    private final MemberDirectory users;
    private final OAuthClientRepository clients;
    private final AccessPlanning planning;
    private final io.aegis.passport.client.OrganizationAccessRules rules;
    private final io.aegis.passport.rbac.RoleRepository roles;

    public record View(Long id,String name,String description,long userCount) {}
    public record AppView(String clientId,String clientName,boolean enabled,boolean restricted,boolean allowed) {}
    @Transactional(readOnly=true) public List<View> list() {
        return organizations.findAllByOrderByNameAsc().stream().map(o->new View(o.getId(),o.getName(),o.getDescription(),users.countByOrganizationId(o.getId()))).toList();
    }
    public Organization require(Long id) {
        return organizations.findById(id).orElseThrow(()->BusinessException.of(ErrorCode.BAD_REQUEST,"组织不存在，请刷新后重新选择"));
    }
    @Transactional public View save(Long id,String name,String description) {
        name=name==null?"":name.trim();
        if(name.isEmpty() || name.length()>100 || (description!=null && description.length()>255))throw BusinessException.of(ErrorCode.BAD_REQUEST,"组织名称需 1-100 个字符，说明最多 255 个字符");
        if(id==null?organizations.existsByNameIgnoreCase(name):organizations.existsByNameIgnoreCaseAndIdNot(name,id))throw BusinessException.of(ErrorCode.BAD_REQUEST,"组织名称已存在");
        Organization org=id==null?new Organization():require(id);
        org.setName(name);org.setDescription(description==null?null:description.trim());
        org=organizations.saveAndFlush(org);
        if(id!=null)users.renameOrganization(id,name);
        return new View(org.getId(),org.getName(),org.getDescription(),users.countByOrganizationId(org.getId()));
    }
    @Transactional public void delete(Long id) {
        Organization org=require(id);
        if(roles.existsByOrganizationId(id)) throw BusinessException.of(ErrorCode.BAD_REQUEST,"请先移除该组织的角色");
        if(users.countByOrganizationId(id)>0)throw BusinessException.of(ErrorCode.BAD_REQUEST,"请先移出该组织的成员，再删除组织");
        String value=id.toString();
        if(clients.findAll().stream().anyMatch(c->ClientAccessPolicy.csv(c.getAllowedOrganizations()).contains(value)||ClientAccessPolicy.csv(c.getDeniedOrganizations()).contains(value)))
            throw BusinessException.of(ErrorCode.BAD_REQUEST,"组织仍被应用访问规则引用，请先在应用中移除规则");
        organizations.delete(org);
    }
    @Transactional(readOnly=true) public List<MemberProfile> members(Long id) {
        require(id);return users.inOrganization(id);
    }
    @Transactional public void setMember(Long orgId,Long userId,boolean member) {
        move(orgId,userId,member,null,false);
    }
    @Transactional public void move(Long orgId,Long userId,boolean member,String expected,boolean requirePreview) {
        require(orgId);
        var user=users.lockById(userId).orElseThrow(()->BusinessException.of(ErrorCode.USER_NOT_FOUND));
        if(!member && !Objects.equals(user.getOrganizationId(),orgId))return;
        planning.update(user,member?orgId:0L,null,expected,requirePreview);
    }
    @Transactional(readOnly=true) public List<AppView> apps(Long id) {
        require(id);return clients.findAllByOrderByCreatedAtDesc().stream().map(c->new AppView(c.getClientId(),c.getClientName(),c.isEnabled(),c.isOrganizationRestricted(),ClientAccessPolicy.organizationAllowed(c,id))).toList();
    }
    @Transactional public void setApps(Long id,Map<String,Boolean> changes) {
        require(id);
        rules.setApps(id, changes);
    }
}
