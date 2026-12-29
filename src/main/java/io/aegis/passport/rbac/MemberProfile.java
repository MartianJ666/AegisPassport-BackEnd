package io.aegis.passport.rbac;

import java.time.Instant;
import java.util.Set;

/** Public fields returned to authorized role and organization administrators. */
public interface MemberProfile {
    Long getId();
    String getUsername();
    String getEmail();
    String getPhone();
    String getNickname();
    String getAvatar();
    String getAvatarMd5();
    String getOrgName();
    Long getOrganizationId();
    boolean isEmailVerified();
    String getPrimaryRole();
    Set<String> getRoles();
    Set<String> getPermissions();
    boolean isEnabled();
    boolean isLocked();
    int getViolationCount();
    Instant getBannedUntil();
    Instant getCreatedAt();
    Instant getUpdatedAt();
    Instant getLastLoginAt();
    boolean isBanned();
    boolean isNeedsSetup();
}
