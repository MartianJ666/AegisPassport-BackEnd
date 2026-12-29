package io.aegis.passport.integration;

import io.aegis.passport.common.exception.*;
import io.aegis.passport.security.SecurityUtils;
import java.util.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@lombok.extern.slf4j.Slf4j
@Service
public class ReceiptStore implements io.aegis.passport.contracts.RevocationReceipts {
    private final JdbcTemplate db;
    private final List<String> downstream;

    public ReceiptStore(JdbcTemplate db,@Value("${passport.delivery.apps:}") String apps) {
        this.db=db;
        this.downstream=DeliveryApps.parse(apps);
    }
    public List<String> downstreamApps(){return downstream;}

    public record Job(String taskId,String changeId,long userId,long revision,String app,
        String operation,String state,int attempts,long nextMs,long createdMs,Long confirmedMs,
        Long confirmedBy,String detail,Long waitUntilMs) implements Pending {}
    public record Batch(String id,long userId,long revision,String action,Long actorId,long createdMs,
                        List<Job> items,long confirmed,int required,Long lastConfirmedMs,String state) {}
    private static String uuid(){return UUID.randomUUID().toString();}
    private static final org.springframework.jdbc.core.RowMapper<Job> ROW=(r,n)->new Job(
        r.getString("task_id"),r.getString("change_id"),r.getLong("user_id"),r.getLong("revision"),
        r.getString("app"),r.getString("operation"),r.getString("state"),r.getInt("attempts"),
        r.getLong("next_ms"),r.getLong("created_ms"),r.getObject("confirmed_ms",Long.class),
        r.getObject("confirmed_by",Long.class),r.getString("detail"),r.getObject("wait_until_ms",Long.class));

    public boolean hasDeparture(Long uid) {
        return db.queryForObject("SELECT COUNT(*) FROM lifecycle_change WHERE user_id=? AND action_name='DISABLE'",Long.class,uid)>0;
    }
    public boolean hasUnfinished(Long uid) {
        return db.queryForObject("SELECT COUNT(*) FROM app_receipt WHERE user_id=? AND state NOT IN ('CONFIRMED','SUPERSEDED')",Long.class,uid)>0;
    }
    public List<Job> outstanding(Long uid) {
        return db.query("""
            SELECT * FROM app_receipt WHERE user_id=? AND state NOT IN ('CONFIRMED','SUPERSEDED')
            ORDER BY app,revision FOR UPDATE
            """,ROW,uid);
    }
    public String lastChange(Long uid) {
        return db.queryForList("SELECT id FROM lifecycle_change WHERE user_id=? ORDER BY revision DESC LIMIT 1",String.class,uid).stream().findFirst().orElse(null);
    }
    public String begin(Long uid,Long actor,long revision,String action) {
        String id=uuid();
        db.update("INSERT INTO lifecycle_change(id,user_id,actor_id,revision,action_name,created_ms) VALUES(?,?,?,?,?,?)",
                id,uid,actor,revision,action,System.currentTimeMillis());
        return id;
    }
    public void confirmed(String event,String app,String note){add(event,app,"CONFIRMED",note,null);}
    public void schedule(String event,String app,Long deadline) {
        if("offline-jwt".equals(app)) {
            if(deadline==null)throw new IllegalArgumentException("Missing access-token deadline");
        } else if(!downstream.contains(app)) {
            throw new IllegalArgumentException("Revocation adapter is not enabled");
        }
        add(event,app,"PENDING",deadline==null?"等待核对":"等待已签发的访问令牌过期",deadline);
    }
    public void manual(String event,String app,String note){add(event,app,"MANUAL",note,null);}
    private void add(String event,String app,String status,String note,Long deadline) {
        long now=System.currentTimeMillis();
        String task=uuid();
        int inserted=db.update("""
            INSERT INTO app_receipt(task_id,change_id,user_id,revision,app,operation,state,attempts,next_ms,created_ms,confirmed_ms,detail,wait_until_ms)
            SELECT ?,id,user_id,revision,?,action_name,?,0,?,?,?,?,? FROM lifecycle_change WHERE id=?
            """,task,app,status,deadline==null?now:deadline,now,"CONFIRMED".equals(status)?now:null,note,deadline,event);
        if(inserted!=1)throw new IllegalStateException("Missing lifecycle change");
        if("MANUAL".equals(status))record(task,status,note,null);
    }
    public void supersede(Pending job,long revision) {
        var note="已由权限版本 "+revision+" 替代";
        if(db.update("""
            UPDATE app_receipt SET state='SUPERSEDED',lease=NULL,detail=?
            WHERE task_id=? AND revision<? AND state NOT IN ('CONFIRMED','SUPERSEDED')
            """,note,job.taskId(),revision)==1)record(job.taskId(),"SUPERSEDED",note,null);
    }
    public List<Job> due(long now) {
        return db.query("SELECT * FROM app_receipt WHERE state IN ('PENDING','RETRY','ACCEPTED','RUNNING') AND next_ms<=? ORDER BY next_ms,task_id LIMIT 12",ROW,now);
    }
    @Transactional
    public String claim(Job job,long now) {
        String lease=uuid();
        int n=db.update("""
            UPDATE app_receipt SET state='RUNNING',lease=?,attempts=attempts+1,next_ms=?
            WHERE task_id=? AND state IN ('PENDING','RETRY','ACCEPTED','RUNNING') AND attempts=? AND next_ms<=?
            """,lease,now+60000,job.taskId(),job.attempts(),now);
        if(n!=1)return null;
        record(job.taskId(),"RUNNING","RUNNING".equals(job.state())?"接管过期任务":"开始核对",null);
        return lease;
    }
    public boolean latest(Job j,String lease) {
        return db.queryForObject("SELECT COUNT(*) FROM app_receipt WHERE task_id=? AND lease=? AND state='RUNNING' AND next_ms>?",Long.class,j.taskId(),lease,System.currentTimeMillis())==1
            && db.queryForObject("SELECT COUNT(*) FROM app_receipt WHERE user_id=? AND app=? AND revision>? AND state<>'SUPERSEDED'",Long.class,j.userId(),j.app(),j.revision())==0;
    }
    @Transactional
    public boolean finish(Job j,String lease,String state,String detail,long next) {
        long now=System.currentTimeMillis();
        if(db.update("UPDATE app_receipt SET state=?,detail=?,next_ms=?,lease=NULL,confirmed_ms=? WHERE task_id=? AND lease=? AND state='RUNNING' AND next_ms>?",
            state,detail,next,"CONFIRMED".equals(state)?now:null,j.taskId(),lease,now)!=1)return false;
        record(j.taskId(),state,detail,null);
        return true;
    }
    public record Attempt(String state,long atMs,String detail,Long actorId) {}
    public List<Attempt> attempts(String taskId,int offset) {
        return db.query("""
            SELECT state,at_ms,detail,actor_id FROM delivery_attempt WHERE task_id=?
            ORDER BY at_ms DESC,id DESC LIMIT 50 OFFSET ?
            """,(r,n)->new Attempt(r.getString("state"),r.getLong("at_ms"),r.getString("detail"),
                    r.getObject("actor_id",Long.class)),taskId,Math.max(0,offset));
    }
    private void record(String id,String status,String detail,Long actor) {
        if("MANUAL".equals(status))log.warn("撤权待人工核对 task={}",id);
        db.update("INSERT INTO delivery_attempt(id,task_id,state,at_ms,detail,actor_id) VALUES(?,?,?,?,?,?)",uuid(),id,status,System.currentTimeMillis(),detail,actor);
    }
    @Transactional
    public void resolve(String id,boolean retry,String evidence) {
        if(!retry && (evidence==null || !evidence.matches("[A-Za-z0-9_.-]{4,100}")))
            throw BusinessException.of(ErrorCode.BAD_REQUEST,"请提供核查记录编号，勿填写密钥、用户名或正文");
        var actor=SecurityUtils.currentUserId();
        long now=System.currentTimeMillis();
        String status=retry?"PENDING":"CONFIRMED";
        String note=retry?"管理员请求重试":"人工复核 "+evidence;
        int n=db.update("""
            UPDATE app_receipt SET state=?,detail=?,confirmed_ms=?,confirmed_by=?,next_ms=?,
                attempts=CASE WHEN ? THEN 0 ELSE attempts END
            WHERE task_id=? AND user_id<>? AND app NOT IN ('passport','offline-jwt') AND state IN ('MANUAL','ACCEPTED','RETRY')
            """,status,note,retry?null:now,retry?null:actor,now,retry,id,actor);
        if(n!=1)throw BusinessException.of(ErrorCode.BAD_REQUEST,"该任务状态已改变或不可人工操作");
        record(id,status,note,actor);
    }

    private record Change(String id,long user,long revision,String action,Long actor,long time) {}

    public List<Batch> recent(Long uid) {return recent(uid,false,0);}

    /** Fetch the page and all its receipts from the same database snapshot. */
    public List<Batch> recent(Long uid,boolean pendingOnly,int offset) {
        var args=new ArrayList<>();
        String filter=" WHERE 1=1";
        if(uid!=null){filter+=" AND c.user_id=?";args.add(uid);}
        if(pendingOnly)filter+="""
             AND EXISTS (SELECT 1 FROM app_receipt open_task WHERE open_task.change_id=c.id
                 AND open_task.state NOT IN ('CONFIRMED','SUPERSEDED'))
            """;
        args.add(Math.max(0,offset));
        return db.query("""
            SELECT b.id AS event_id,b.user_id AS subject_id,b.revision AS event_revision,
                   b.actor_id,b.created_ms AS event_time,b.action_name,r.*
            FROM (SELECT c.* FROM lifecycle_change c
            """+filter+"""
             ORDER BY c.created_ms DESC,c.revision DESC,c.id DESC LIMIT 60 OFFSET ?) b
            LEFT JOIN app_receipt r ON b.id=r.change_id
            ORDER BY b.created_ms DESC,b.revision DESC,b.id DESC,r.app
            """,r->{
                Map<Change,List<Job>> changes=new LinkedHashMap<>();
                while(r.next()) {
                    var change=new Change(r.getString("event_id"),r.getLong("subject_id"),r.getLong("event_revision"),
                        r.getString("action_name"),r.getObject("actor_id",Long.class),r.getLong("event_time"));
                    var items=changes.computeIfAbsent(change,k->new ArrayList<>());
                    if(r.getString("task_id")!=null)items.add(ROW.mapRow(r,items.size()));
                }
                return changes.entrySet().stream().map(e->batch(e.getKey(),e.getValue())).toList();
            },args.toArray());
    }
    private Batch batch(Change event,List<Job> jobs) {
        long ok=jobs.stream().filter(j->"CONFIRMED".equals(j.state())).count();
        Long latest=jobs.stream().map(Job::confirmedMs).filter(Objects::nonNull).max(Long::compareTo).orElse(null);
        String state=jobs.isEmpty()?"MANUAL":ok==jobs.size()?"COMPLETE":
            jobs.stream().anyMatch(j->"MANUAL".equals(j.state()))?"MANUAL":
            jobs.stream().allMatch(j->Set.of("SUPERSEDED","CONFIRMED").contains(j.state()))?"SUPERSEDED":"PENDING";
        return new Batch(event.id(),event.user(),event.revision(),event.action(),event.actor(),event.time(),
                jobs,ok,jobs.size(),latest,state);
    }
}
