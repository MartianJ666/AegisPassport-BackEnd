package io.aegis.passport.integration;

import io.aegis.passport.client.*;
import io.aegis.passport.integration.ReceiptStore.Job;
import io.aegis.passport.user.UserRepository;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.*;
import java.nio.ByteBuffer;
import java.util.concurrent.*;
import java.net.http.*;
import java.time.Duration;
import java.util.*;
import lombok.RequiredArgsConstructor;
import org.springframework.core.env.Environment;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import tools.jackson.databind.*;
import tools.jackson.databind.json.JsonMapper;

/** The lease is committed before network I/O. A stale lease cannot acknowledge a later decision. */
@Component
@RequiredArgsConstructor
public class RevocationWorker {
    private final ReceiptStore receipts;
    private final UserRepository users;
    private final OAuthClientRepository clients;
    private final Environment env;
    private final HttpClient http=HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2))
        .followRedirects(HttpClient.Redirect.NEVER).build();
    private static final ObjectMapper json=JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).build();
    public record Result(String state,String note) {}
    private static Result manual(String note){return new Result("MANUAL",note);}
    private static Result retry(){return new Result("RETRY","暂未获得有效回执");}
    private static Result pending(){return new Result("ACCEPTED","已受理，等待应用确认");}
    private static Result ok(String note){return new Result("CONFIRMED",note);}
    private static Result stale(){return new Result("SUPERSEDED","已由最新权限状态替代");}

    @Scheduled(initialDelayString="${passport.delivery.initial-ms:30000}",fixedDelayString="${passport.delivery.interval-ms:15000}")
    public void pump() {
        if(!env.getProperty("passport.delivery.enabled",Boolean.class,true))return;
        for(var j:receipts.due(System.currentTimeMillis())) {
            if(Thread.currentThread().isInterrupted())break;
            dispatch(j);
        }
    }
    public void dispatch(Job j) {
        String lease=receipts.claim(j,System.currentTimeMillis());
        if(lease==null)return;
        Result result;
        try {
            result=deliver(j,lease);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();result=retry();
        } catch (Exception e) {
            // Do not log remote response bodies, bearer credentials or request details.
            result=retry();
        }
        if(!"offline-jwt".equals(j.app()) && Set.of("RETRY","ACCEPTED").contains(result.state()) && j.attempts()>=7)
            result=manual("连续 8 次未确认，需人工核对");
        long delay=Math.min(3600L,15L<<Math.min(8,j.attempts()));
        long now=System.currentTimeMillis();
        long next=Set.of("RETRY","ACCEPTED").contains(result.state())?now+delay*1000:now;
        receipts.finish(j,lease,result.state(),result.note(),next);
    }
    private Result deliver(Job j,String lease) throws Exception {
        if("offline-jwt".equals(j.app())) {
            if(j.waitUntilMs()==null || j.waitUntilMs()>System.currentTimeMillis())return retry();
            return ok("已超过配置的令牌最长有效期及宽限时间");
        }
        if(!receipts.latest(j,lease))return stale();
        if(!receipts.downstreamApps().contains(j.app()))
            return manual("应用未启用自动核对，请复核先前的撤权记录和当前权限");
        var checksRequired=DeliveryApps.CHECKS.get(j.app());
        var u=users.findById(j.userId()).orElse(null);
        if(u==null)return manual("账号记录缺失，需核对下游身份");
        if(u.getAccessVersion()!=j.revision() || u.isEnabled() && "DISABLE".equals(j.operation()))
            return manual("账号状态已更新，需核对旧凭据与当前访问权限");
        if(u.isEnabled()) {
            var loaded=users.findByUsername(u.getUsername()).orElseThrow();
            var c=clients.findByClientId(j.app()).orElse(null);
            if(!Objects.equals(loaded.getId(),u.getId()) || loaded.getAccessVersion()!=j.revision()
                    || ClientAccessPolicy.allowed(c,loaded))
                return manual("当前准入已改变，请核验旧凭据失效及最终权限，保留当前获批的访问");
        }
        String prefix="passport.delivery."+j.app()+".";
        String endpoint=env.getProperty(prefix+"url","");
        String key=env.getProperty(prefix+"key","");
        if(endpoint.isBlank() || key.isBlank())return manual(switch(j.app()) {
            case "gitea" -> "待核对 Git 登录会话、个人令牌和 SSH 凭据";
            case "pan" -> "待核对网盘登录、共享链接和写入权限";
            default -> "待核对 Office 登录、协作和编辑权限";
        });
        URI uri;
        try {uri=URI.create(endpoint);}
        catch(IllegalArgumentException e){return manual("回执接口地址未通过验证");}
        if(uri.getUserInfo()!=null || uri.getHost()==null || uri.getQuery()!=null || uri.getFragment()!=null ||
                !("https".equals(uri.getScheme()) || "http".equals(uri.getScheme()) && "127.0.0.1".equals(uri.getHost())))
            return manual("回执接口地址未通过验证");
        var payload=Map.of("taskId",j.taskId(),"changeId",j.changeId(),"subject",j.userId(),
            "version",j.revision(),"application",j.app(),"action","revoke","requiredChecks",checksRequired);
        var request=HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(4))
             .header("Content-Type","application/json").header("Idempotency-Key",j.taskId())
             .header("Authorization","Bearer "+key)
             .POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(payload))).build();
        if(!receipts.latest(j,lease))return stale();
        var pending=http.sendAsync(request,info->new LimitedBody());
        HttpResponse<byte[]> response;
        try {
            response=pending.get(5,TimeUnit.SECONDS);
        } finally {
            if(!pending.isDone())pending.cancel(true);
        }
        int code=response.statusCode();
        if(code==202)return pending();
        if(code==408 || code==429 || code>=500)return retry();
        if(code!=200)return manual("应用拒绝或未出具完整回执");
        var reply=json.readTree(response.body());
        if(reply==null || !reply.isObject() || !j.taskId().equals(reply.path("taskId").asString(""))
            || !j.changeId().equals(reply.path("changeId").asString(""))
            || !j.app().equals(reply.path("application").asString(""))
            || !exact(reply.path("version"),j.revision()) || !exact(reply.path("subject"),j.userId()))return retry();
        return switch(reply.path("state").asString("")) {
            case "accepted","pending" -> pending();
            case "revoked" -> {
                var checks=reply.path("checks");
                boolean complete=checksRequired.stream().allMatch(k->checks.path(k).isBoolean() && checks.path(k).booleanValue());
                yield complete?ok("应用已逐项确认本次撤权和权限版本"):new Result("ACCEPTED","已受理，缺少部分撤权检查结果");
            }
            case "rejected","failed" -> manual("应用反馈撤权未完成，请核查记录后重试");
            default -> retry();
        };
    }

    private static boolean exact(JsonNode value,long expected) {
        return value.isIntegralNumber() && value.canConvertToLong() && value.longValue()==expected;
    }

    /** Bound an unexpected or stalled reply before materializing it. */
    private static final class LimitedBody implements HttpResponse.BodySubscriber<byte[]> {
        private final CompletableFuture<byte[]> result=new CompletableFuture<>();
        private final ByteArrayOutputStream buffer=new ByteArrayOutputStream();
        private Flow.Subscription subscription;
        public CompletionStage<byte[]> getBody(){return result;}
        public void onSubscribe(Flow.Subscription subscription){
            this.subscription=subscription;
            subscription.request(1);
        }
        public void onNext(List<ByteBuffer> blocks){
            for(var b:blocks){
                if(b.remaining()>4096-buffer.size()){
                    subscription.cancel();
                    result.completeExceptionally(new IOException("Receipt too large"));
                    return;
                }
                var part=new byte[b.remaining()];
                b.get(part);
                buffer.writeBytes(part);
            }
            subscription.request(1);
        }
        public void onError(Throwable t){result.completeExceptionally(t);}
        public void onComplete(){result.complete(buffer.toByteArray());}
    }
}
