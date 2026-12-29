package io.aegis.passport.security;

import io.aegis.passport.audit.Audit;
import io.aegis.passport.common.api.ApiResult;
import jakarta.servlet.http.*;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/verification")
@RequiredArgsConstructor
public class VerificationController {
    private final PasskeyService service;
    public record Secret(String passwordEncrypted,String recoveryCode) {}
    public record Answer(String credential,String label) {}
    @ModelAttribute
    public void noStore(HttpServletResponse res){res.setHeader("Cache-Control","no-store");}
    @GetMapping
    public Object status(HttpServletRequest req) {return ApiResult.ok(service.status(req));}
    @PostMapping("/password")
    @Audit(module="security",action="STEP_UP",description="近期验证或恢复")
    public Object password(@RequestBody Secret body,HttpServletRequest req) {
        service.password(req,body.passwordEncrypted(),body.recoveryCode());
        return ApiResult.ok();
    }
    @PostMapping("/options")
    public Object options(@RequestParam boolean register,HttpServletRequest req) {
        return ApiResult.ok(service.options(req,register));
    }
    @PostMapping("/finish")
    @Audit(module="security",action="PASSKEY",description="验证或登记通行密钥")
    public Object finish(@RequestParam boolean register,@RequestBody Answer body,HttpServletRequest req) {
        return ApiResult.ok(service.finish(req,register,body.credential(),body.label()));
    }
    @PostMapping("/recovery")
    @Audit(module="security",action="RECOVERY_CODES",description="更换恢复码")
    public Object recovery(HttpServletRequest req) {return ApiResult.ok(service.replaceCodes(req));}
    @DeleteMapping("/{id}")
    @Audit(module="security",action="REMOVE_PASSKEY",description="撤销通行密钥")
    public Object delete(@PathVariable String id,HttpServletRequest req){
        service.remove(req,id);return ApiResult.ok();
    }
}
