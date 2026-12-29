package io.aegis.passport.auth.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

public final class AuthDtos {
    private AuthDtos() {}

    @Data
    public static class LoginRequest {
        @NotBlank private String username;
        @NotBlank private String password;
    }

    public static class RegisterRequest extends io.aegis.passport.user.dto.UserDtos.RegisterRequest {}

    @Data
    public static class LoginResponse {
        private String token;
        private Long userId;
        private String username;
        private String nickname;
        private String email;
        private String primaryRole;
    }

    @Data
    public static class SendCodeRequest {
        @Email @NotBlank private String email;
    }

    public static class ChangePasswordRequest extends io.aegis.passport.user.dto.UserDtos.ChangePasswordRequest {}
}
