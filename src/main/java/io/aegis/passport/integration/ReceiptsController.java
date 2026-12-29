package io.aegis.passport.integration;

import io.aegis.passport.audit.Audit;
import io.aegis.passport.common.api.ApiResult;
import io.aegis.passport.rbac.PermissionCatalog;
import io.aegis.passport.rbac.annotation.*;
import io.aegis.passport.user.AccountLifecycle;
import java.util.*;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/admin/lifecycle")
@RequireRole("admin")
@RequiredArgsConstructor
public class ReceiptsController {
    private final AccountLifecycle lifecycle;
    private final ReceiptStore receipts;
    private final JdbcTemplate db;
    public record Resolve(boolean retry,String evidence) {}
    @io.aegis.passport.contracts.RecentAuth
    @PostMapping("/{userId}/disable")
    @RequirePermission(PermissionCatalog.USER_WRITE)
    @Audit(module="security",action="OFFBOARD",description="停用并撤权",targetExpression="#userId")
    public Object offboard(@PathVariable Long userId) {
        return ApiResult.ok(lifecycle.setEnabled(userId,false));
    }
    @GetMapping
    @RequirePermission(PermissionCatalog.AUDIT_READ)
    public Object list(@RequestParam(required=false) Long userId,
                       @RequestParam(defaultValue="false") boolean pendingOnly,
                       @RequestParam(defaultValue="0") int offset) {
        return ApiResult.ok(receipts.recent(userId,pendingOnly,offset));
    }
    @GetMapping("/receipts/{id}/attempts")
    @RequirePermission(PermissionCatalog.AUDIT_READ)
    @Audit(module="security",action="RECEIPT_HISTORY",description="核对撤权投递记录",targetExpression="#id")
    public Object attempts(@PathVariable String id,@RequestParam(defaultValue="0") int offset) {
        return ApiResult.ok(receipts.attempts(id,offset));
    }
    @io.aegis.passport.contracts.RecentAuth
    @PostMapping("/receipts/{id}")
    @RequirePermission(value={PermissionCatalog.USER_WRITE,PermissionCatalog.AUDIT_READ,
            PermissionCatalog.LIFECYCLE_REVIEW},requireAll=true)
    @Audit(module="security",action="RECEIPT",description="撤权复核或重试",targetExpression="#id")
    public Object resolve(@PathVariable String id,@RequestBody Resolve request) {
        receipts.resolve(id,request.retry(),request.evidence());
        return ApiResult.ok();
    }
    @GetMapping("/overview")
    @RequirePermission(PermissionCatalog.AUDIT_READ)
    public Object overview() {
        long now=System.currentTimeMillis();
        var counts=new LinkedHashMap<String,Object>();
        counts.put("outstanding",db.queryForObject("SELECT COUNT(*) FROM app_receipt WHERE state NOT IN ('CONFIRMED','SUPERSEDED')",Long.class));
        counts.put("manual",db.queryForObject("SELECT COUNT(*) FROM app_receipt WHERE state='MANUAL'",Long.class));
        counts.put("overdue",db.queryForObject("""
            SELECT COUNT(*) FROM app_receipt
            WHERE state IN ('PENDING','RUNNING','RETRY','ACCEPTED') AND COALESCE(wait_until_ms,created_ms)<?
            """,Long.class,now-300000));
        counts.put("lastSuccess",db.queryForObject("SELECT MAX(confirmed_ms) FROM app_receipt",Long.class));
        counts.put("accessRequests",db.queryForObject("SELECT COUNT(*) FROM access_review WHERE status='PENDING' AND created_ms>?",Long.class,now-86400000));
        counts.put("keyRequests",db.queryForObject("SELECT COUNT(*) FROM key_request WHERE status='PENDING' AND created_ms>? AND expires_ms>?",Long.class,now-86400000,now));
        counts.put("legacyKeys",db.queryForObject("SELECT COUNT(*) FROM api_keys WHERE consumer_id IS NULL AND enabled=TRUE AND admin_disabled=FALSE",Long.class));
        counts.put("expiring",db.queryForObject("SELECT COUNT(*) FROM api_keys WHERE expires_at BETWEEN ? AND ? AND enabled=TRUE AND admin_disabled=FALSE",Long.class,
                new java.sql.Timestamp(now),new java.sql.Timestamp(now+7*86400000L)));
        counts.put("failedNotices",db.queryForObject("SELECT COUNT(*) FROM identity_notice WHERE mail_state IN ('FAILED','PENDING','UNAVAILABLE') AND at_ms BETWEEN ? AND ?",Long.class,now-86400000L,now-300000L));
        return ApiResult.ok(counts);
    }
}
