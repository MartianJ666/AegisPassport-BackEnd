package io.aegis.passport.security;

import io.aegis.passport.auth.LoginAttemptService;
import io.aegis.passport.common.exception.*;
import io.aegis.passport.session.*;
import io.aegis.passport.user.UserRepository;
import io.aegis.passport.user.entity.User;
import jakarta.servlet.http.HttpServletRequest;
import java.net.URI;
import java.security.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.webauthn.api.*;
import org.springframework.security.web.webauthn.jackson.WebauthnJacksonModule;
import org.springframework.security.web.webauthn.management.*;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

@Service
public class PasskeyService {
    private final UserRepository users;
    private final JdbcTemplate db;
    private final SessionProofs proofs;
    private final IdentityNotices notices;
    private final SessionService sessions;
    private final PasswordEncoder passwords;
    private final RsaTransportService rsa;
    private final LoginAttemptService attempts;
    private final String origin;
    private final JdbcPublicKeyCredentialUserEntityRepository identities;
    private final JdbcUserCredentialRepository credentials;
    private final Webauthn4JRelyingPartyOperations rp;
    private final JsonMapper mapper=JsonMapper.builder().addModule(new WebauthnJacksonModule()).build();
    private final SecureRandom random=new SecureRandom();
    private record Challenge(long uid,long deadline,Object options) {}
    private final Map<String,Challenge> challenges=new ConcurrentHashMap<>();
    public record Device(String id,String label,Instant created,Instant lastUsed) {}

    public PasskeyService(UserRepository users,JdbcTemplate db,SessionProofs proofs,IdentityNotices notices,
            SessionService sessions,PasswordEncoder passwords,RsaTransportService rsa,LoginAttemptService attempts,
            @Value("${passport.passkeys.origin:${passport.frontend-url:http://localhost:8420}}")String origin) {
        this.users=users;this.db=db;this.proofs=proofs;this.notices=notices;this.sessions=sessions;
        this.passwords=passwords;this.rsa=rsa;this.attempts=attempts;this.origin=origin;
        URI uri=URI.create(origin);
        if(uri.getHost()==null || uri.getUserInfo()!=null || !uri.getPath().isEmpty() || uri.getQuery()!=null
            || uri.getFragment()!=null || !("https".equals(uri.getScheme()) ||
                "http".equals(uri.getScheme()) && "localhost".equals(uri.getHost())))throw new IllegalArgumentException("WebAuthn origin");
        identities=new JdbcPublicKeyCredentialUserEntityRepository(db);
        credentials=new JdbcUserCredentialRepository(db);
        var entity=PublicKeyCredentialRpEntity.builder().id(uri.getHost()).name("AegisPassport").build();
        rp=new Webauthn4JRelyingPartyOperations(identities,credentials,entity,Set.of(origin));
        rp.setCustomizeCreationOptions(o->o.timeout(Duration.ofMinutes(2))
            .authenticatorSelection(AuthenticatorSelectionCriteria.builder().residentKey(ResidentKeyRequirement.REQUIRED)
                .userVerification(UserVerificationRequirement.REQUIRED).build()));
        rp.setCustomizeRequestOptions(o->o.timeout(Duration.ofMinutes(2)).userVerification(UserVerificationRequirement.REQUIRED));
    }
    private static BusinessException refused() {return BusinessException.of(ErrorCode.BAD_REQUEST,"验证失败或已过期，请重试");}
    private User current(HttpServletRequest req) {
        if(!origin.equals(req.getHeader("Origin")) || SessionService.sessionId(req)==null)
            throw BusinessException.of(ErrorCode.FORBIDDEN,"请从登录主站进行验证");
        User u=users.lockById(SecurityUtils.currentUserId()).orElseThrow(PasskeyService::refused);
        if(!u.isEnabled() || u.isBanned() || u.isLocked() || u.isNeedsSetup())throw refused();
        return u;
    }
    private void requireAdmin(User u) {
        if(!proofs.enabled() || u.getRoles().stream().noneMatch(r->"admin".equals(r.getCode())))
            throw BusinessException.of(ErrorCode.FORBIDDEN,"当前仅向管理员开放登记");
    }
    private List<Device> devices(Long uid) {
        var identity=identities.findByUsername(SessionProofs.handle(uid));
        if(identity==null)return List.of();
        return credentials.findByUserId(identity.getId()).stream().map(c->new Device(c.getCredentialId().toBase64UrlString(),
            c.getLabel(),c.getCreated(),c.getLastUsed())).toList();
    }
    @Transactional(readOnly=true)
    public Map<String,Object> status(HttpServletRequest req) {
        Long uid=SecurityUtils.currentUserId();
        boolean enrolled=proofs.enrolled(uid);
        var result=new LinkedHashMap<String,Object>();
        result.put("enabled",proofs.enabled());
        result.put("origin",origin);
        result.put("enrolled",enrolled);
        result.put("recent",proofs.fresh(uid,SessionService.sessionId(req)));
        boolean pending=proofs.needsSecondFactor(uid,SessionService.sessionId(req));
        result.put("pending",pending);
        if(!pending) {
            result.put("devices",devices(uid));
            result.put("recoveryRemaining",db.queryForObject("SELECT COUNT(*) FROM recovery_code WHERE user_id=?",Long.class,uid));
            result.put("notices",notices.list(uid));
        }
        return result;
    }
    @Transactional
    public void password(HttpServletRequest req,String ciphertext,String code) {
        User u=current(req);long uid=u.getId();
        String key="recent:"+uid;
        if(attempts.isLocked(key))throw refused();
        String password;
        try {password=rsa.decryptStrict(ciphertext);}
        catch(IllegalArgumentException ex){attempts.loginFailed(key);throw refused();}
        if(!passwords.matches(password,u.getPassword())) {attempts.loginFailed(key);throw refused();}
        boolean recovering=proofs.enabled() && proofs.enrolled(uid);
        if(recovering) {
            if(code==null || code.length()>80 || db.update("DELETE FROM recovery_code WHERE user_id=? AND code_hash=?",uid,digest(code.strip()))!=1) {
                attempts.loginFailed(key);throw refused();
            }
            sessions.revokeOthers(uid,SessionService.sessionId(req),"RECOVERY",u.getUsername());
            notices.notifyTrusted(u,"使用一次性恢复码登录，其他设备已退出");
        }
        attempts.loginSucceeded(key);
        proofs.mark(uid,SessionService.sessionId(req),recovering?"RECOVERY":"PASSWORD");
    }

    private String digest(String code) {
        try{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code.getBytes(java.nio.charset.StandardCharsets.UTF_8)));}
        catch(NoSuchAlgorithmException e){throw new IllegalStateException(e);}
    }
    private List<String> issueCodes(long uid) {
        var result=new ArrayList<String>();
        db.update("DELETE FROM recovery_code WHERE user_id=?",uid);
        for(int n=0;n<8;n++){
            byte[] raw=new byte[18];random.nextBytes(raw);
            String code=Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
            db.update("INSERT INTO recovery_code(user_id,code_hash,created_ms) VALUES(?,?,?)",uid,digest(code),System.currentTimeMillis());
            result.add(code);
        }
        return result;
    }
    @Transactional
    public List<String> replaceCodes(HttpServletRequest req) {
        var u=current(req);proofs.requireVerified(req);
        if(!proofs.enrolled(u.getId()))throw refused();
        notices.notifyTrusted(u,"已更换恢复码");
        return issueCodes(u.getId());
    }
    @Scheduled(fixedDelay=120000)
    public void clean(){challenges.values().removeIf(v->v.deadline()<System.currentTimeMillis());}

    @Transactional
    public Object options(HttpServletRequest req,boolean register) {
        User u=current(req);
        if(!proofs.enabled())throw refused();
        if(register) {
            requireAdmin(u);proofs.requireVerified(req);
            if(devices(u.getId()).size()>=10)throw BusinessException.of(ErrorCode.BAD_REQUEST,"最多登记 10 把通行密钥");
        } else if(!proofs.enrolled(u.getId()))throw refused();
        var subject=UsernamePasswordAuthenticationToken.authenticated(SessionProofs.handle(u.getId()),null,List.of());
        Object opt=register?rp.createPublicKeyCredentialCreationOptions(new ImmutablePublicKeyCredentialCreationOptionsRequest(subject)):
            rp.createCredentialRequestOptions(new ImmutablePublicKeyCredentialRequestOptionsRequest(subject));
        challenges.put(SessionService.sessionId(req),new Challenge(u.getId(),System.currentTimeMillis()+150000,opt));
        return mapper.readTree(mapper.writeValueAsBytes(opt));
    }
    @Transactional
    public List<String> finish(HttpServletRequest req,boolean register,String payload,String label) {
        User u=current(req);long uid=u.getId();
        String sid=SessionService.sessionId(req);
        Challenge challenge=challenges.remove(sid);
        if(!proofs.enabled() || challenge==null || challenge.uid()!=uid || challenge.deadline()<System.currentTimeMillis()
                || payload==null || payload.length()>128000)throw refused();
        List<String> backup=List.of();
        if(register){requireAdmin(u);proofs.requireVerified(req);}
        try {
            if(register && challenge.options() instanceof PublicKeyCredentialCreationOptions opt) {
                if(label==null || label.isBlank() || label.length()>60 || devices(uid).size()>=10)throw refused();
                var key=mapper.readValue(payload,new TypeReference<PublicKeyCredential<AuthenticatorAttestationResponse>>(){});
                if(credentials.findByCredentialId(key.getRawId())!=null || !SessionProofs.handle(uid).equals(opt.getUser().getName()))throw refused();
                boolean first=!proofs.enrolled(uid);
                rp.registerCredential(new ImmutableRelyingPartyRegistrationRequest(opt,new RelyingPartyPublicKey(key,label.strip())));
                if(first)backup=issueCodes(uid);
                notices.notifyTrusted(u,"已登记新的通行密钥");
            } else if(!register && challenge.options() instanceof PublicKeyCredentialRequestOptions opt) {
                var key=mapper.readValue(payload,new TypeReference<PublicKeyCredential<AuthenticatorAssertionResponse>>(){});
                var entity=rp.authenticate(new RelyingPartyAuthenticationRequest(opt,key));
                if(!SessionProofs.handle(uid).equals(entity.getName()))throw refused();
            } else throw refused();
        } catch(BusinessException e) {throw e;}
        catch(RuntimeException e){throw refused();}
        proofs.mark(uid,sid,"PASSKEY");
        return backup;
    }
    @Transactional
    public void remove(HttpServletRequest req,String id) {
        var u=current(req);proofs.requireVerified(req);
        if(id==null || devices(u.getId()).stream().noneMatch(d->id.equals(d.id())))throw refused();
        credentials.delete(Bytes.fromBase64(id));
        if(!proofs.enrolled(u.getId()))db.update("DELETE FROM recovery_code WHERE user_id=?",u.getId());
        sessions.revokeOthers(u.getId(),SessionService.sessionId(req),"PASSKEY_REMOVED",u.getUsername());
        notices.notifyTrusted(u,"已移除通行密钥，其他设备已退出");
    }
}
