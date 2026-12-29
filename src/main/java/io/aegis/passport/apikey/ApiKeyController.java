package io.aegis.passport.apikey;

import io.aegis.passport.audit.Audit;
import io.aegis.passport.common.api.ApiResult;
import io.aegis.passport.rbac.PermissionCatalog;
import io.aegis.passport.rbac.annotation.RequirePermission;
import io.aegis.passport.security.SecurityUtils;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.time.Instant;
import java.util.Map;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequiredArgsConstructor
public class ApiKeyController {

    private final ApiKeyService service;

    // ── User endpoints ─────────────────────────────────────────────────────

    @io.aegis.passport.contracts.RecentAuth
    @PostMapping("/api/api-keys")
    @RequirePermission(PermissionCatalog.APIKEY_READ)
    @Audit(module = "API密钥", action = "创建", description = "创建 API 密钥")
    public ResponseEntity<ApiResult<Map<String, Object>>> create(
            @Valid @RequestBody CreateRequest req) {
        return ResponseEntity.ok(ApiResult.ok(
                service.issue(SecurityUtils.currentUserId(),req.name,req.scopes,
                        req.expiresAt,req.consumerId,req.serviceAccount)));
    }

    @GetMapping("/api/api-keys/my")
    @RequirePermission(PermissionCatalog.APIKEY_READ)
    public ResponseEntity<ApiResult<?>> listMine() {
        return ResponseEntity.ok(ApiResult.ok(service.listMine(SecurityUtils.currentUsername())));
    }

    @io.aegis.passport.contracts.RecentAuth
    @DeleteMapping("/api/api-keys/my/{id}")
    @RequirePermission(PermissionCatalog.APIKEY_READ)
    @Audit(module = "API密钥", action = "删除", description = "删除 API 密钥", targetExpression = "#id")
    public ResponseEntity<ApiResult<Void>> deleteMine(@PathVariable Long id) {
        service.deleteMine(id, SecurityUtils.currentUsername());
        return ResponseEntity.ok(ApiResult.ok());
    }

    @io.aegis.passport.contracts.RecentAuth
    @PatchMapping("/api/api-keys/my/{id}/toggle")
    @RequirePermission(PermissionCatalog.APIKEY_READ)
    public ResponseEntity<ApiResult<?>> toggleMine(@PathVariable Long id) {
        return ResponseEntity.ok(ApiResult.ok(service.toggleMine(id, SecurityUtils.currentUsername())));
    }

    @io.aegis.passport.contracts.RecentAuth
    @PostMapping("/api/api-keys/my/{id}/rotation")
    @RequirePermission(PermissionCatalog.APIKEY_READ)
    @Audit(module="apikey",action="ROTATE",description="轮换密钥",targetExpression="#id")
    public Object rotate(@PathVariable Long id,@RequestBody CreateRequest req) {
        return ApiResult.ok(service.rotate(id,SecurityUtils.currentUserId(),req.scopes,req.expiresAt,req.consumerId));
    }
    @io.aegis.passport.contracts.RecentAuth
    @PostMapping("/api/api-keys/my/{id}/retire")
    @RequirePermission(PermissionCatalog.APIKEY_READ)
    @Audit(module="apikey",action="RETIRE",description="确认切换后撤销旧密钥",targetExpression="#id")
    public Object retire(@PathVariable Long id) {
        service.finishRotation(id,SecurityUtils.currentUserId());
        return ApiResult.ok();
    }
    @PostMapping("/api/api-keys/requests")
    @RequirePermission(PermissionCatalog.APIKEY_READ)
    @Audit(module="apikey",action="APPLY",description="申请全部密钥操作权限")
    public Object apply(@RequestBody CreateRequest req) {
        return ApiResult.ok(service.apply(req.name,req.consumerId,req.serviceAccount,req.expiresAt,req.reason));
    }
    @GetMapping("/api/api-keys/requests")
    @RequirePermission(PermissionCatalog.APIKEY_READ)
    public Object requests() {return ApiResult.ok(service.requests(false));}
    @GetMapping("/api/admin/api-keys/requests")
    @RequirePermission(PermissionCatalog.APIKEY_ADMIN)
    public Object adminRequests() {return ApiResult.ok(service.requests(true));}
    @io.aegis.passport.contracts.RecentAuth
    @PostMapping("/api/admin/api-keys/requests/{id}")
    @RequirePermission(PermissionCatalog.APIKEY_ADMIN)
    @Audit(module="apikey",action="DECIDE",description="审批密钥权限",targetExpression="#id")
    public Object decide(@PathVariable String id,@RequestParam boolean approve) {
        service.decide(id,approve);
        return ApiResult.ok();
    }
    @io.aegis.passport.contracts.RecentAuth
    @PostMapping("/api/api-keys/requests/{id}/collect")
    @RequirePermission(PermissionCatalog.APIKEY_READ)
    @Audit(module="apikey",action="COLLECT",description="领取已审批的密钥",targetExpression="#id")
    public Object collect(@PathVariable String id) {return ApiResult.ok(service.collect(id));}

    @io.aegis.passport.contracts.RecentAuth
    @PostMapping("/api/admin/api-keys/{id}/handoff")
    @RequirePermission(PermissionCatalog.APIKEY_ADMIN)
    @Audit(module="apikey",action="HANDOFF",description="交接服务账号负责人",targetExpression="#id")
    public Object handoff(@PathVariable Long id,@RequestParam Long ownerId) {
        service.handoff(id,ownerId);
        return ApiResult.ok();
    }

    // ── Admin endpoints ────────────────────────────────────────────────────

    @RequirePermission(PermissionCatalog.APIKEY_ADMIN)
    @GetMapping("/api/admin/api-keys")
    public ResponseEntity<ApiResult<?>> listAll() {
        return ResponseEntity.ok(ApiResult.ok(service.listAll()));
    }

    @RequirePermission(PermissionCatalog.APIKEY_ADMIN)
    @io.aegis.passport.contracts.RecentAuth
    @DeleteMapping("/api/admin/api-keys/{id}")
    public ResponseEntity<ApiResult<Void>> deleteById(@PathVariable Long id) {
        service.deleteById(id);
        return ResponseEntity.ok(ApiResult.ok());
    }

    @RequirePermission(PermissionCatalog.APIKEY_ADMIN)
    @io.aegis.passport.contracts.RecentAuth
    @PatchMapping("/api/admin/api-keys/{id}/toggle")
    public ResponseEntity<ApiResult<?>> toggleAdmin(@PathVariable Long id) {
        return ResponseEntity.ok(ApiResult.ok(service.toggleAdmin(id)));
    }

    // ── Public verify ──────────────────────────────────────────────────────

    @PostMapping("/api/public/api-keys/verify")
    public ResponseEntity<ApiResult<Map<String, Object>>> verify(
            @RequestBody VerifyRequest req) {
        return ResponseEntity.ok(ApiResult.ok(service.verify(req.apiKey, req.apiSecret,req.consumerId,req.operation)));
    }

    @Data
    public static class CreateRequest {
        @NotBlank private String name;
        private String scopes;
        private Instant expiresAt;
        private String consumerId;
        private String reason;
        private boolean serviceAccount;
    }

    @Data
    public static class VerifyRequest {
        private String apiKey;
        private String apiSecret;
        private String operation;
        private String consumerId;
    }
}
