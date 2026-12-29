package io.aegis.passport.client;

import io.aegis.passport.audit.Audit;
import io.aegis.passport.common.api.ApiResult;
import io.aegis.passport.rbac.annotation.*;
import io.aegis.passport.rbac.PermissionCatalog;
import java.util.Set;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.*;

@RestController
@RequiredArgsConstructor
@RequestMapping("/api/admin/access")
public class AccessPlanController {
    private final AccessPlanning planning;
    private final AccessReviews reviews;
    public record Target(Long organizationId, Set<String> groups) {}
    public record Application(Long userId,String clientId,int hours,String reason) {}
    public record Verdict(boolean approve) {}

    @PostMapping("/{id}/preview")
    @RequirePermission(value={PermissionCatalog.USER_READ, PermissionCatalog.CLIENT_READ},requireAll=true)
    public Object preview(@PathVariable Long id,@RequestBody Target target) {
        return ApiResult.ok(planning.preview(id,target.organizationId(),target.groups()));
    }

    @GetMapping("/reviews") @RequireRole("admin")
    public Object list() { return ApiResult.ok(reviews.recent()); }
    @PostMapping("/reviews") @RequireRole("admin")
    @Audit(module="client",action="ACCESS_REQUEST",description="申请限时应用准入")
    public Object request(@RequestBody Application req) {
        if(req.userId()==null || req.clientId()==null)throw AccessPlanning.invalid("请选择成员和应用");
        return ApiResult.ok(reviews.request(req.userId(),req.clientId(),req.hours(),req.reason()));
    }
    @io.aegis.passport.contracts.RecentAuth
    @PostMapping("/reviews/{id}/decision") @RequireRole("admin")
    @Audit(module="client",action="ACCESS_DECISION",description="审批限时应用准入",targetExpression="#id")
    public Object decision(@PathVariable String id,@RequestBody Verdict req) {
        reviews.decide(id,req.approve());
        return ApiResult.ok();
    }
}
