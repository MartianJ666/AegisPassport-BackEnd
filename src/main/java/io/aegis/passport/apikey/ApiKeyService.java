package io.aegis.passport.apikey;

import io.aegis.passport.apikey.entity.ApiKey;
import io.aegis.passport.common.exception.BusinessException;
import io.aegis.passport.common.exception.ErrorCode;
import io.aegis.passport.user.UserRepository;
import io.aegis.passport.user.entity.User;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.*;
import io.aegis.passport.client.*;
import io.aegis.passport.security.SecurityUtils;
import org.springframework.jdbc.core.JdbcTemplate;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class ApiKeyService implements io.aegis.passport.contracts.PersonalKeyRetirement {

    private final ApiKeyRepository repo;
    private final UserRepository userRepo;
    private final JdbcTemplate db;
    private final OAuthClientRepository clients;
    private final BCryptPasswordEncoder secretEncoder = new BCryptPasswordEncoder();
    private final SecureRandom random = new SecureRandom();

    private static final long DAY=86_400_000L;
    private static final Set<String> SCOPES=Set.of("verify","profile");

    private static BusinessException invalid(String reason) {
        return BusinessException.of(ErrorCode.BAD_REQUEST,reason);
    }
    private static boolean usable(User u) {
        return u!=null && u.isEnabled() && !u.isLocked() && !u.isBanned() && !u.isNeedsSetup();
    }
    private User owner(Long id) {
        User owner=userRepo.lockById(id).orElseThrow(()->BusinessException.of(ErrorCode.USER_NOT_FOUND));
        if(!usable(owner))throw invalid("负责人不可用");
        return owner;
    }
    private void consumerAllowed(User owner,String app) {
        if(app==null || app.isBlank() || app.length()>128)throw invalid("请选择使用方");
        if(!"passport".equals(app) && !clients.findByClientId(app).map(c->ClientAccessPolicy.allowed(c,owner)).orElse(false))
            throw invalid("负责人无此应用的准入许可");
    }
    private Instant expiry(Instant until) {
        Instant now=Instant.now();
        if(until==null || !until.isAfter(now) || until.isAfter(now.plusSeconds(365L*86400)))throw invalid("有效期需在未来 365 天内");
        return until;
    }
    private String label(String name) {
        if(name==null || name.isBlank() || name.length()>100)throw invalid("请输入不超过 100 个字符的名称");
        return name.strip();
    }
    private String narrow(String scopes) {
        Set<String> set=ClientAccessPolicy.csv(scopes);
        if(set.isEmpty() || !SCOPES.containsAll(set))throw invalid("请勾选允许的操作范围");
        if(set.equals(SCOPES))throw invalid("全部操作须单独申请");
        return String.join(",",set);
    }

    // Source compatibility for internal integrations using read as a synonym for profile.
    @Transactional
    public Map<String,Object> create(String username,String name,String scopes,Instant until) {
        var user=userRepo.findByUsername(username).orElseThrow(()->BusinessException.of(ErrorCode.USER_NOT_FOUND));
        if(until!=null && !until.isAfter(Instant.now())) throw invalid("到期时间必须在将来");
        return issue(user.getId(),name,"read".equals(scopes)?"profile":scopes,
                until==null?Instant.now().plusSeconds(90*86400):until,"passport",false);
    }

    @Transactional
    public Map<String,Object> issue(Long uid,String name,String scopes,Instant until,String app,boolean service) {
        var u=owner(uid);
        consumerAllowed(u,app);
        return mint(u,label(name),narrow(scopes),expiry(until),app,service,service?UUID.randomUUID().toString():null);
    }

    private Map<String,Object> mint(User owner,String name,String scopes,Instant expiresAt,String app,boolean service,String subject) {
        byte[] keyBytes = new byte[24];
        random.nextBytes(keyBytes);
        String rawKey = "ak_" + Base64.getUrlEncoder().withoutPadding().encodeToString(keyBytes);
        byte[] secBytes = new byte[32];
        random.nextBytes(secBytes);
        String rawSecret = "as_" + Base64.getUrlEncoder().withoutPadding().encodeToString(secBytes);
        ApiKey key = ApiKey.builder()
                .name(name).apiKey(rawKey).apiSecret(secretEncoder.encode(rawSecret))
                .consumerId(app).serviceAccount(service).subjectId(subject)
                .scopes(scopes).enabled(true).expiresAt(expiresAt).owner(owner).build();
        repo.saveAndFlush(key);
        // Secret shown only once
        return Map.of("id", key.getId(), "apiKey", rawKey, "apiSecret", rawSecret,
                "name", name, "createdAt", key.getCreatedAt());
    }

    @Transactional(readOnly = true)
    public List<ApiKeyView> listMine(String username) {
        User owner = userRepo.findByUsername(username)
                .orElseThrow(() -> BusinessException.of(ErrorCode.USER_NOT_FOUND));
        return repo.findByOwnerIdOrderByCreatedAtDesc(owner.getId()).stream().map(ApiKeyView::from).toList();
    }

    @Transactional
    public void deleteMine(Long id, String username) {
        User owner = userRepo.findByUsername(username)
                .orElseThrow(() -> BusinessException.of(ErrorCode.USER_NOT_FOUND));
        ApiKey key = repo.findByIdAndOwnerId(id, owner.getId())
                .orElseThrow(() -> BusinessException.of(ErrorCode.API_KEY_NOT_FOUND));
        repo.delete(key);
    }

    @Transactional
    public ApiKeyView toggleMine(Long id, String username) {
        User owner = userRepo.findByUsername(username)
                .orElseThrow(() -> BusinessException.of(ErrorCode.USER_NOT_FOUND));
        ApiKey key = repo.findByIdAndOwnerId(id, owner.getId())
                .orElseThrow(() -> BusinessException.of(ErrorCode.API_KEY_NOT_FOUND));
        if(key.getRetiredMs()!=null)throw invalid("已撤销的密钥不能重新启用");
        key.setEnabled(!key.isEnabled());
        return ApiKeyView.from(repo.save(key));
    }

    // ── Admin ─────────────────────────────────────────────────────────────────

    @Transactional(readOnly = true)
    public List<ApiKeyView> listAll() { return repo.findAllByOrderByCreatedAtDesc().stream().map(ApiKeyView::from).toList(); }

    @Transactional
    public void deleteById(Long id) {
        repo.delete(repo.findById(id)
                .orElseThrow(() -> BusinessException.of(ErrorCode.API_KEY_NOT_FOUND)));
    }

    @Transactional
    public ApiKeyView toggleAdmin(Long id) {
        ApiKey key = repo.findById(id)
                .orElseThrow(() -> BusinessException.of(ErrorCode.API_KEY_NOT_FOUND));
        if(key.getRetiredMs()!=null)throw invalid("已撤销的密钥不能重新启用");
        key.setAdminDisabled(!key.isAdminDisabled());
        return ApiKeyView.from(repo.save(key));
    }

    @Transactional
    public Map<String,Object> rotate(Long id, Long uid,String scopes,Instant expiresAt,String consumerId) {
        User u=owner(uid);
        var old=repo.lockById(id).filter(k->k.getOwner().getId().equals(uid))
            .orElseThrow(()->BusinessException.of(ErrorCode.API_KEY_NOT_FOUND));
        if(old.getRetiredMs()!=null || old.isAdminDisabled() || old.getSuccessorId()!=null || !old.isEnabled())
            throw invalid("该密钥已停用或已轮换");
        var app=old.getConsumerId()==null?consumerId:old.getConsumerId();
        consumerAllowed(u,app);
        var next=narrow(scopes);
        if(old.getConsumerId()!=null && !ClientAccessPolicy.csv(old.getScopes()).containsAll(ClientAccessPolicy.csv(next)))
            throw invalid("轮换只能缩小原有授权");
        var result=mint(u,old.getName(),next,expiry(expiresAt),app,old.isServiceAccount(),old.getSubjectId());
        old.setSuccessorId(((Number)result.get("id")).longValue());
        Instant cutoff=Instant.now().plusSeconds(86400);
        if(old.getExpiresAt()==null || old.getExpiresAt().isAfter(cutoff))old.setExpiresAt(cutoff);
        return result;
    }
    private static void retire(ApiKey key) {
        if(key.getRetiredMs()==null)key.setRetiredMs(System.currentTimeMillis());
        key.setEnabled(false);
        key.setAdminDisabled(true);
    }
    @Transactional
    public void finishRotation(Long id,Long uid) {
        var old=repo.lockById(id).filter(k->k.getOwner().getId().equals(uid)).orElseThrow(()->BusinessException.of(ErrorCode.API_KEY_NOT_FOUND));
        if(old.getSuccessorId()==null)throw invalid("当前密钥尚未轮换");
        retire(old);
    }
    @Transactional
    public void handoff(Long id,Long next) {
        User u=owner(next);
        var key=repo.lockById(id).orElseThrow(()->BusinessException.of(ErrorCode.API_KEY_NOT_FOUND));
        if(!key.isServiceAccount() || key.getRetiredMs()!=null)throw invalid("只能交接有效的服务账号");
        consumerAllowed(u,key.getConsumerId());
        for(var k:repo.findByOwnerIdOrderByCreatedAtDesc(key.getOwner().getId()))
            if(k.isServiceAccount() && Objects.equals(k.getSubjectId(),key.getSubjectId()) && k.getRetiredMs()==null)k.setOwner(u);
    }

    /** A departing person cannot leave a machine without a responsible contact. */
    @Transactional
    public void retirePersonal(Long uid) {
        for (var k:repo.lockByOwner(uid)) {
            if(k.isServiceAccount() && k.getRetiredMs()==null && (k.getExpiresAt()==null || k.getExpiresAt().isAfter(Instant.now())))
                throw invalid("请先交接服务账号 "+k.getId()+" 的负责人");
            if(!k.isServiceAccount())retire(k);
        }
        db.update("UPDATE key_request SET status='SUPERSEDED' WHERE owner_id=? AND status IN ('PENDING','APPROVED')",uid);
    }

    @Transactional
    public String apply(String name,String consumer,boolean service,Instant until,String reason) {
        var u=owner(SecurityUtils.currentUserId());
        consumerAllowed(u,consumer);
        if(reason==null || reason.isBlank() || reason.length()>240)throw invalid("请填写申请理由");
        String id=UUID.randomUUID().toString();
        db.update("INSERT INTO key_request(id,owner_id,requested_name,consumer_id,service_account,reason,expires_ms,created_ms,status) VALUES(?,?,?,?,?,?,?,?,'PENDING')",
            id,u.getId(),label(name),consumer,service,reason.strip(),expiry(until).toEpochMilli(),System.currentTimeMillis());
        return id;
    }
    public List<Map<String,Object>> requests(boolean admin) {
        String query="SELECT * FROM key_request "+(admin?"":"WHERE owner_id=? ")+"ORDER BY created_ms DESC LIMIT 100";
        var rows=admin?db.queryForList(query):db.queryForList(query,SecurityUtils.currentUserId());
        for(var r:rows) {
            if(Set.of("APPROVED","PENDING").contains(r.get("status")) && expired(r))r.put("status","EXPIRED");
        }
        return rows;
    }
    private boolean expired(Map<String,Object> r) {
        return ((Number)r.get("created_ms")).longValue()+DAY<=System.currentTimeMillis()
            || ((Number)r.get("expires_ms")).longValue()<=System.currentTimeMillis();
    }
    @Transactional
    public void decide(String id,boolean approve) {
        Long actor=SecurityUtils.currentUserId();
        long now=System.currentTimeMillis();
        if(db.update("UPDATE key_request SET status=?,approved_by=?,decided_ms=? WHERE id=? AND owner_id<>? AND status='PENDING' AND expires_ms>? AND created_ms>?",
                approve?"APPROVED":"REJECTED",actor,now,id,actor,now,now-DAY)!=1)throw invalid("不能自批，或申请已过期或已处理");
    }
    @Transactional
    public Map<String,Object> collect(String id) {
        var u=owner(SecurityUtils.currentUserId());
        var rows=db.queryForList("SELECT * FROM key_request WHERE owner_id=? AND id=? AND status='APPROVED' FOR UPDATE",u.getId(),id);
        if(rows.size()!=1 || expired(rows.getFirst()))throw invalid("暂不可领取或已过期");
        var r=rows.getFirst();
        String app=(String)r.get("consumer_id");
        consumerAllowed(u,app);
        db.update("UPDATE key_request SET status='COLLECTED' WHERE id=?",id);
        boolean service=Boolean.TRUE.equals(r.get("service_account")) || "1".equals(String.valueOf(r.get("service_account")));
        return mint(u,(String)r.get("requested_name"),"verify,profile",Instant.ofEpochMilli(((Number)r.get("expires_ms")).longValue()),
                app,service,service?UUID.randomUUID().toString():null);
    }
    @Transactional
    public Map<String,Object> verify(String rawKey,String rawSecret) {
        return verify(rawKey,rawSecret,"passport","verify");
    }

    @Transactional
    public Map<String,Object> verify(String rawKey,String rawSecret,String app,String operation) {
        Map<String,Object> failure=Map.of("valid",false,"message","密钥验证失败");
        if(rawSecret==null || rawSecret.length()>72 || rawKey==null || rawKey.length()>64)return failure;
        var key=repo.findByApiKey(rawKey).orElse(null);
        if(key==null || !key.isEnabled() || key.isAdminDisabled() || key.getRetiredMs()!=null ||
            (key.getExpiresAt()!=null && !Instant.now().isBefore(key.getExpiresAt())) ||
            !usable(key.getOwner()) || !secretEncoder.matches(rawSecret,key.getApiSecret())) return failure;
        boolean legacy=key.getConsumerId()==null;
        var scopes=ClientAccessPolicy.csv(key.getScopes());
        if(!legacy) {
            if(!key.getConsumerId().equals(app) || operation==null || !scopes.contains(operation))return failure;
            if(!"passport".equals(app) && !clients.findByClientId(app).map(c->ClientAccessPolicy.allowed(c,key.getOwner())).orElse(false))return failure;
        } else if(operation!=null && !scopes.isEmpty() && !scopes.contains(operation)) return failure;
        key.setLastUsedAt(Instant.now());
        key.setUseCount(key.getUseCount()+1);
        var result=new LinkedHashMap<String,Object>();
        result.put("valid",true);
        result.put("message","验证成功");
        result.put("scopes",key.getScopes()==null?"":key.getScopes());
        if(key.isServiceAccount())result.put("subject",key.getSubjectId());
        else if(legacy || "profile".equals(operation)) {
            result.put("userId",key.getOwner().getId());
            result.put("username",key.getOwner().getUsername());
        }
        return result;
    }
}
