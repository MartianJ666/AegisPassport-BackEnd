package io.aegis.passport.client;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import io.aegis.passport.client.entity.OAuthClient;
import io.aegis.passport.common.exception.BusinessException;
import io.aegis.passport.organization.OrganizationRepository;
import io.aegis.passport.organization.entity.Organization;
import io.aegis.passport.rbac.RoleRepository;
import io.aegis.passport.rbac.entity.Role;
import io.aegis.passport.user.UserRepository;
import io.aegis.passport.user.entity.User;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.springframework.data.domain.Sort;
import org.springframework.jdbc.core.JdbcTemplate;

/** Differential tests on synthetic members and applications. No Spring context or external data. */
class ClientAccessParityTests {
    // The original policy reads the wall clock. Use distant deadlines here and a fixed clock for edge cases.
    private static final Instant NOW = Instant.now();
    private static final Instant PAST = NOW.minusSeconds(86400);
    private static final Instant FUTURE = NOW.plusSeconds(86400);
    private static final long EXPIRES = FUTURE.toEpochMilli();

    private record OrgRule(boolean restricted, String allow, String deny) {}
    private record Grant(String allow, Map<String, Long> deadlines) {}

    private static final List<OrgRule> ORGANIZATIONS = List.of(
        new OrgRule(false, null, null),
        new OrgRule(false, "112", " 12 "),
        new OrgRule(true, "", null),
        new OrgRule(true, " 12,12, ,", "112"),
        new OrgRule(true, "112", null),
        new OrgRule(true, "12,112", "12"));
    private static final List<Grant> GRANTS = List.of(
        new Grant(null, null),
        new Grant(" 17, 7, 7 ", null),
        new Grant("7", Map.of("17", EXPIRES)),
        new Grant("7", Map.of("7", EXPIRES)),
        new Grant("7", Map.of("7", PAST.toEpochMilli())),
        new Grant("7", Collections.singletonMap("7", null)),
        new Grant("17", Map.of("7", EXPIRES)));

    private enum Status { ACTIVE, DISABLED, LOCKED, BANNED, BAN_LAPSED }

    private static Role role(String code) {
        return Role.builder().code(code).build();
    }

    private static User member(Status status, Long org, List<String> codes) {
        return User.builder().id(7L).organizationId(org).enabled(status != Status.DISABLED)
            .locked(status == Status.LOCKED)
            .bannedUntil(status == Status.BANNED ? FUTURE : status == Status.BAN_LAPSED ? PAST : null)
            .roles(codes == null ? null : codes.stream().map(ClientAccessParityTests::role).collect(Collectors.toSet()))
            .build();
    }

    @Test
    void existingDecisionsMatchTheOriginalPolicyAcrossAllCombinations() {
        int combinations = 0, permitted = 0, grantOnly = 0;
        List<List<String>> subjects = Arrays.asList(null, List.of(), List.of("guest"),
            List.of("member"), List.of("MEMBER", "admin"));
        for (Status status : Status.values())
        for (Long org : Arrays.asList(null, 12L, 112L))
        for (List<String> codes : subjects) {
            User user = member(status, org, codes);
            for (boolean enabled : List.of(true, false))
            for (OrgRule rule : ORGANIZATIONS)
            for (String required : Arrays.asList(null, " , ", "admin", " manager,MeMbEr, member "))
            for (String denied : List.of("17", " 17,7 "))
            for (Grant grant : GRANTS) {
                var client = OAuthClient.builder().enabled(enabled).allowedRoles(required)
                    .organizationRestricted(rule.restricted()).allowedOrganizations(rule.allow())
                    .deniedOrganizations(rule.deny()).deniedUsers(denied)
                    .allowedUsers(grant.allow()).allowedUserExpirations(grant.deadlines()).build();
                var original = Legacy.allowed(client, user, codes);
                var current = ClientAccessPolicy.decide(client, user, org, codes, true, NOW);
                var noGrant = ClientAccessPolicy.decide(client, user, org, codes, false, NOW);
                var stripped = client.toBuilder().allowedUsers(null).allowedUserExpirations(null).build();
                if (original != current.allowed() || original != ClientAccessPolicy.allowed(client, user, codes)
                    || original != Legacy.allowed(client, user) || original != ClientAccessPolicy.allowed(client, user)
                    || noGrant.allowed() != Legacy.allowed(stripped, user, codes)) {
                    fail("Policy mismatch for status=" + status + ", org=" + org + ", roles=" + codes
                        + ", enabled=" + enabled + ", rule=" + rule + ", required=" + required
                        + ", denied=" + denied + ", grant=" + grant + ", old=" + original
                        + ", new=" + current + ", without grant=" + noGrant);
                }
                combinations++;
                if (original) permitted++;
                if (original && !noGrant.allowed()) grantOnly++;
            }
        }
        assertEquals(50_400, combinations);
        // Two account states can pass. Of 18 organization and 20 role pairs, 8 and 13 pass.
        // Three grant states override both restrictions. Four require ordinary admission.
        assertEquals(2 * (3 * 18 * 20 + 4 * 8 * 13), permitted);
        assertEquals(2 * 3 * (18 * 20 - 8 * 13), grantOnly);
        System.out.printf("Legacy parity: %d combinations, %d admitted, %d refused, %d grant-only admissions.%n",
            combinations, permitted, combinations - permitted, grantOnly);
    }

    @Test
    void missingUserOrClientRemainsDenied() {
        User user = member(Status.ACTIVE, 12L, List.of("admin"));
        var client = OAuthClient.builder().allowedUsers("7").build();
        assertFalse(Legacy.allowed(null, user) || ClientAccessPolicy.allowed(null, user));
        assertFalse(Legacy.allowed(client, null) || ClientAccessPolicy.allowed(client, null));
        assertFalse(Legacy.allowed(null, null) || ClientAccessPolicy.allowed(null, null));
    }

    @Test
    void temporaryAccessAndBansEndAtTheirExactMillisecond() {
        var end = Instant.parse("2030-01-02T03:04:05.006Z");
        var user = member(Status.ACTIVE, 12L, List.of("member"));
        var client = OAuthClient.builder().allowedRoles("admin").allowedUsers("7")
            .allowedUserExpirations(Map.of("7", end.toEpochMilli())).build();
        for (int offset : new int[]{-1, 0, 1}) {
            var at = end.plusMillis(offset);
            assertEquals(offset < 0, Legacy.individualGrantActive(client, "7", at));
            assertEquals(offset < 0, ClientAccessPolicy.individualGrantActive(client, "7", at));
            var result = ClientAccessPolicy.decide(client, user, 12L, List.of("member"), true, at);
            assertEquals(offset < 0, result.allowed());
            assertEquals(offset < 0 ? end.toEpochMilli() : null, result.expiresMs());
            assertEquals(offset < 0 ? "个人特批" : "缺少应用所需角色", result.reason());
            var fallback = ClientAccessPolicy.decide(client, user, 12L, List.of("admin"), true, at);
            assertTrue(fallback.allowed());
            assertEquals(offset < 0 ? "个人特批" : "匹配角色 admin", fallback.reason());
            var banned = member(Status.ACTIVE, 12L, List.of("admin"));
            banned.setBannedUntil(end);
            var check = ClientAccessPolicy.decide(client, banned, 12L, List.of("admin"), true, at);
            assertEquals(offset >= 0, check.allowed());
            assertEquals(offset < 0 ? end.toEpochMilli() : null, check.expiresMs());
        }
    }

    private record Move(Long destination, Set<String> selected, boolean onlyScoped,
                        Long expectedOrg, List<String> expectedRoles) {}

    private static final class Fixture {
        final User user;
        final List<OAuthClient> apps = new ArrayList<>();
        final List<Object> published = new ArrayList<>();
        final AccessPlanning planning;
        final JdbcTemplate db = mock(JdbcTemplate.class);

        Fixture(boolean onlyScoped) {
            var local = Role.builder().id(1L).code("region-a").organizationId(12L).build();
            var other = Role.builder().id(2L).code("region-b").organizationId(112L).build();
            var member = Role.builder().id(3L).code("member").build();
            var basic = Role.builder().id(4L).code("user").build();
            var allRoles = List.of(local, other, member, basic);
            user = User.builder().id(7L).organizationId(12L).orgName("A").primaryRole("region-a")
                .roles(new HashSet<>(onlyScoped ? Set.of(local) : Set.of(local, member))).build();

            add("open", null);
            add("org-a", null).setDeniedOrganizations("112");
            var orgB = add("org-b", null);
            orgB.setOrganizationRestricted(true);
            orgB.setAllowedOrganizations("112");
            for (var r : allRoles) add(r.getCode(), r.getCode());
            grant("temporary", "admin", EXPIRES).setDeniedOrganizations("12,112");
            grant("permanent", "admin", null);
            grant("expired", "admin", PAST.toEpochMilli());
            grant("denied", null, EXPIRES).setDeniedUsers("7");
            grant("fallback", "member", EXPIRES);
            grant("disabled", null, EXPIRES).setEnabled(false);

            var users = mock(UserRepository.class);
            var orgs = mock(OrganizationRepository.class);
            var roles = mock(RoleRepository.class);
            var clients = mock(OAuthClientRepository.class);
            when(users.findById(7L)).thenReturn(Optional.of(user));
            when(orgs.existsById(12L)).thenReturn(true);
            when(orgs.existsById(112L)).thenReturn(true);
            when(orgs.findById(112L)).thenReturn(Optional.of(Organization.builder().id(112L).name("B").build()));
            when(roles.findByCode("user")).thenReturn(Optional.of(basic));
            when(roles.findByCodeIn(anySet())).thenAnswer(call -> {
                Set<String> selected = call.getArgument(0);
                return allRoles.stream().filter(r -> selected.contains(r.getCode())).collect(Collectors.toSet());
            });
            when(clients.findAll(Sort.by("id"))).thenReturn(apps);
            when(clients.lockPolicies()).thenReturn(apps);
            planning = new AccessPlanning(clients, orgs, new io.aegis.passport.user.AccountDirectory(users), roles, db, published::add);
        }

        private OAuthClient add(String name, String roles) {
            var app = OAuthClient.builder().id((long) apps.size() + 1).clientId(name).clientName(name)
                .allowedRoles(roles).build();
            apps.add(app);
            return app;
        }

        private OAuthClient grant(String name, String required, Long end) {
            var app = add(name, required);
            app.setAllowedUsers("7,17");
            app.setAllowedUserExpirations(end == null ? Map.of("17", EXPIRES)
                : Map.of("7", end, "17", EXPIRES));
            return app;
        }
    }

    @Test
    void previewAppliedAccessAndRevocationAgreeWithTransformedLegacyInputs() {
        var moves = List.of(
            new Move(112L, null, false, 112L, List.of("member")),
            new Move(112L, Set.of("member", "region-b"), false, 112L, List.of("member", "region-b")),
            new Move(112L, null, true, 112L, List.of("user")),
            new Move(0L, null, false, null, List.of("member")),
            new Move(12L, Set.of("member"), false, 12L, List.of("member")),
            new Move(null, Set.of("user"), false, 12L, List.of("user")));
        int comparisons = 0, lostCount = 0, gainedCount = 0;
        for (var move : moves) {
            var f = new Fixture(move.onlyScoped());
            var plan = f.planning.preview(7L, move.destination(), move.selected());
            boolean moving = !Objects.equals(12L, move.expectedOrg());
            assertEquals(12L, f.user.getOrganizationId());
            assertEquals(12L, plan.fromOrg());
            assertEquals(move.expectedOrg(), plan.toOrg());
            assertEquals(move.expectedRoles(), plan.afterRoles());
            assertEquals(move.onlyScoped() ? List.of("region-a") : List.of("member", "region-a"), plan.beforeRoles());
            assertEquals(13, plan.apps().size());
            verifyNoInteractions(f.db);
            assertTrue(f.published.isEmpty());

            // Compare to the old policy on an independent target snapshot, before applying the plan.
            var target = member(Status.ACTIVE, move.expectedOrg(), move.expectedRoles());
            var lost = new ArrayList<String>();
            for (int index = 0; index < f.apps.size(); index++) {
                var app = f.apps.get(index);
                var entry = plan.apps().get(index);
                var key = move + " / " + app.getClientId();
                boolean granted = app.getAllowedUsers() != null;
                if (granted) assertEquals("7,17", app.getAllowedUsers(), key);
                var after = moving && granted
                    ? app.toBuilder().allowedUsers("17").allowedUserExpirations(Map.of("17", EXPIRES)).build()
                    : app;
                boolean oldBefore = Legacy.allowed(app, f.user);
                boolean oldAfter = Legacy.allowed(after, target);
                assertEquals(app.getClientId(), entry.clientId(), key);
                assertEquals(oldBefore, entry.before().allowed(), key);
                assertEquals(oldAfter, entry.after().allowed(), key);
                assertEquals(moving && granted, entry.grantRemoved(), key);
                if (oldBefore && !oldAfter) lost.add(app.getClientId());
                if (!oldBefore && oldAfter) gainedCount++;
                comparisons++;
            }
            f.planning.update(f.user, move.destination(), move.selected(), plan.version(), true);
            assertEquals(move.expectedOrg(), f.user.getOrganizationId());
            assertEquals(move.expectedRoles(), f.user.getRoles().stream().map(Role::getCode).sorted().toList());
            assertTrue(move.expectedRoles().contains(f.user.getPrimaryRole()));
            for (int index = 0; index < f.apps.size(); index++) {
                var app = f.apps.get(index);
                var entry = plan.apps().get(index);
                assertEquals(entry.after().allowed(), ClientAccessPolicy.allowed(app, f.user), entry.clientId());
                if (app.getAllowedUserExpirations() != null) {
                    assertEquals(moving ? "17" : "7,17", app.getAllowedUsers());
                    assertEquals(EXPIRES, app.getAllowedUserExpirations().get("17"));
                    if (moving) assertFalse(app.getAllowedUserExpirations().containsKey("7"));
                }
            }
            assertEquals(1, f.published.size());
            var event = assertInstanceOf(AccessPlanning.PolicyChanged.class, f.published.getFirst());
            assertEquals(7L, event.userId());
            assertEquals(lost, event.lostClients());
            lostCount += lost.size();
        }
        assertEquals(78, comparisons);
        assertEquals(19, lostCount);
        assertEquals(6, gainedCount);
        System.out.printf("Transfers and role changes: %d plans, %d app comparisons, %d lost, %d gained.%n",
            moves.size(), comparisons, lostCount, gainedCount);
    }

    @Test
    void invalidScopesMissingConfirmationAndExpiredPreviewNeverCommit() {
        var f = new Fixture(false);
        for (Set<String> codes : List.of(Set.of("region-a"), Set.of("missing"), Set.<String>of())) {
            assertThrows(BusinessException.class, () -> f.planning.preview(7L, 112L, codes));
            assertThrows(BusinessException.class, () -> f.planning.update(f.user, 112L, codes, null, false));
        }
        assertThrows(BusinessException.class, () -> f.planning.preview(7L, 999L, null));
        assertThrows(BusinessException.class, () -> f.planning.update(f.user, 112L, null, null, true));
        var plan = f.planning.preview(7L, 112L, null);
        var temporary = f.apps.stream().filter(a -> a.getClientId().equals("temporary")).findFirst().orElseThrow();
        temporary.setAllowedUserExpirations(Map.of("7", PAST.toEpochMilli(), "17", EXPIRES));
        assertThrows(BusinessException.class, () -> f.planning.update(f.user, 112L, null, plan.version(), true));
        assertEquals(12L, f.user.getOrganizationId());
        assertEquals("7,17", temporary.getAllowedUsers());
        assertTrue(f.published.isEmpty());
        verifyNoInteractions(f.db);
    }

    // Frozen v1.0 client/ClientAccessPolicy.java, nested and renamed for classpath isolation.
    // Original file SHA-256: 27EF956BBBE38D626923D76178362FE7F41920669A2B6E800AFD0555509D7E0F.
    private static final class Legacy {
        private Legacy() {}
        public static Set<String> csv(String value) {
            if(value==null || value.isBlank()) return new LinkedHashSet<>();
            return Arrays.stream(value.split(",")).map(String::trim).filter(s->!s.isEmpty())
                    .collect(Collectors.toCollection(LinkedHashSet::new));
        }
        public static boolean organizationAllowed(OAuthClient client,Long organizationId) {
            String id=organizationId==null?null:organizationId.toString();
            if(id!=null && csv(client.getDeniedOrganizations()).contains(id))return false;
            return !client.isOrganizationRestricted() || (id!=null && csv(client.getAllowedOrganizations()).contains(id));
        }
        public static boolean allowed(OAuthClient client,User user,Collection<String> roles) {
            if(client==null || !client.isEnabled() || user==null || !user.isEnabled() || user.isLocked() || user.isBanned())return false;
            String id=String.valueOf(user.getId());
            if(csv(client.getDeniedUsers()).contains(id))return false;
            // Only administrators can manage this explicit override.
            if(individualGrantActive(client,id,java.time.Instant.now()))return true;
            if(!organizationAllowed(client,user.getOrganizationId()))return false;
            Set<String> wanted=csv(client.getAllowedRoles());
            return wanted.isEmpty() || (roles!=null && roles.stream().anyMatch(r->wanted.stream().anyMatch(r::equalsIgnoreCase)));
        }
        public static boolean allowed(OAuthClient client,User user) {
            return allowed(client,user,user==null || user.getRoles()==null?Set.of():user.getRoles().stream().map(r->r.getCode()).toList());
        }
        public static boolean individualGrantActive(OAuthClient client,String userId,java.time.Instant now) {
            if(!csv(client.getAllowedUsers()).contains(userId))return false;
            if(client.getAllowedUserExpirations()==null || !client.getAllowedUserExpirations().containsKey(userId))return true;
            Long expires=client.getAllowedUserExpirations().get(userId);
            return expires!=null && expires>now.toEpochMilli();
        }
    }
}
