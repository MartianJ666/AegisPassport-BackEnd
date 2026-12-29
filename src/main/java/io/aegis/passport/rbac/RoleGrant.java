package io.aegis.passport.rbac;

/** A live membership edge. Nulls preserve accounts without roles and roles without grants. */
public record RoleGrant(String role, Long permissionId) {}
