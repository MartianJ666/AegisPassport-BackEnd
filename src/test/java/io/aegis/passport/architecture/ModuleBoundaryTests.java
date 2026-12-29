package io.aegis.passport.architecture;

import static org.junit.jupiter.api.Assertions.*;

import io.aegis.passport.PassportApplication;
import io.aegis.passport.user.UserRepository;
import io.aegis.passport.user.entity.User;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.*;
import java.util.function.Consumer;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.asm.ClassReader;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.data.jpa.repository.Query;

class ModuleBoundaryTests {
    private static BoundaryScan scan;

    @BeforeAll
    static void inspectApplication() throws Exception {
        var location = PassportApplication.class.getProtectionDomain().getCodeSource().getLocation();
        scan = BoundaryScan.inspect(Path.of(location.toURI()));
    }

    private static String module(String pkg) {
        return switch (pkg) {
            case "user", "external" -> "identity";
            case "client", "organization", "rbac" -> "policy";
            case "auth", "security", "session", "oauth", "consent" -> "login";
            case "apikey" -> "machine";
            case "integration" -> "apps";
            case "common", "config" -> "core";
            case "email", "audit", "file", "monitor", "contracts", "announcement", "systemconfig" -> pkg;
            default -> throw new AssertionError("Assign the new application package to a module: " + pkg);
        };
    }

    @Test
    void noCyclicModuleEdges() {
        Map<String, Set<String>> graph = new TreeMap<>();
        Map<String, Set<String>> sources = new TreeMap<>();
        scan.graph.forEach((pkg, references) -> {
            String from = module(pkg);
            for (String target : references) {
                String to = module(target);
                if (from.equals(to)) continue;
                graph.computeIfAbsent(from, ignored -> new TreeSet<>()).add(to);
                sources.computeIfAbsent(from + "->" + to, ignored -> new TreeSet<>())
                    .addAll(scan.evidence.get(pkg + "->" + target));
            }
        });
        var cycles = BoundaryScan.cyclicEdges(graph);
        sources.keySet().retainAll(cycles);
        assertEquals(Set.of(), cycles, () -> "Cyclic module dependencies " + sources);
    }

    @Test
    void preserveDependencyDirectionEvenIfAnOppositeEdgeIsRemoved() {
        Map<String, Set<String>> forbidden = Map.of(
            "identity", Set.of("login"),
            "policy", Set.of("identity", "login"),
            "login", Set.of("apps"),
            "audit", Set.of("policy", "login"));
        Map<String, Set<String>> violations = new TreeMap<>();
        scan.graph.forEach((pkg, references) -> {
            var blocked = forbidden.getOrDefault(module(pkg), Set.of());
            for (String target : references) {
                if (blocked.contains(module(target))) {
                    String edge = pkg + "->" + target;
                    violations.put(edge, scan.evidence.get(edge));
                }
            }
        });
        assertEquals(Map.of(), violations, () -> "Forbidden module dependencies " + violations);
    }

    @Test
    void sharedContractsDoNotDependOnImplementations() {
        assertEquals(Set.of(), scan.graph.get("contracts"));
    }

    // Direct writes must be owned even between two packages in the same logical module.
    @Test
    void noDirectWritesAcrossPackages() {
        assertEquals(Map.of(), scan.writes, () -> "Cross-package writes " + scan.writes);
    }

    @Test
    void everyMigratedTableHasAnOwner() throws IOException {
        var create = Pattern.compile("(?i)\\bcreate\\s+table\\s+(?:if\\s+not\\s+exists\\s+)?[\u0060\"]?(\\w+)");
        var tables = new TreeSet<String>();
        var resolver = new PathMatchingResourcePatternResolver();
        for (var resource : resolver.getResources("classpath*:db/migration/V*.sql")) {
            var matcher = create.matcher(resource.getContentAsString(StandardCharsets.UTF_8));
            while (matcher.find()) tables.add(matcher.group(1).toLowerCase(Locale.ROOT));
        }
        assertFalse(tables.isEmpty());
        assertEquals(tables, BoundaryScan.OWNERS.keySet());
        assertTrue(scan.graph.keySet().containsAll(BoundaryScan.OWNERS.values()));
    }

    @Test
    void cyclesIncludeAllParticipatingEdgesButExcludeIncomingAndOutgoingEdges() {
        Map<String, Set<String>> graph = new HashMap<>(Map.of(
            "start", Set.of("a"), "a", Set.of("b"), "b", Set.of("c"), "c", Set.of("end")));
        assertEquals(Set.of(), BoundaryScan.cyclicEdges(graph));
        graph.put("c", Set.of("a", "end"));
        assertEquals(Set.of("a->b", "b->c", "c->a"), BoundaryScan.cyclicEdges(graph));
    }

    // Only its compiled bytecode is read. No persistence call or query in this fixture executes.
    private static class Violations {
        void mutate(User member, UserRepository users) {
            member.setUsername("fixture");
            member.getRoles().clear();
            users.save(member);
            users.incrementViolationCount(1L);
            users.findByUsername("fixture");
        }

        Consumer<User> methodReference(UserRepository users) { return users::delete; }

        @Query("UPDATE User u SET u.enabled=false")
        void update() {}
    }

    private static ClassReader bytecode(Class<?> type) throws IOException {
        try (var in = type.getResourceAsStream("/" + type.getName().replace('.', '/') + ".class")) {
            return new ClassReader(Objects.requireNonNull(in).readAllBytes());
        }
    }

    @Test
    void scannerDetectsRepositoryEntityAndQueryViolations() throws IOException {
        var fixture = new BoundaryScan();
        fixture.catalog(bytecode(User.class));
        fixture.catalog(bytecode(UserRepository.class));
        fixture.read(bytecode(Violations.class));
        String caller = "architecture.ModuleBoundaryTests$Violations#";
        assertEquals(Map.of(
            caller + "mutate -> user.entity.User.setUsername", 1,
            caller + "mutate -> user.entity.User.getRoles.clear", 1,
            caller + "mutate -> user.UserRepository.save", 1,
            caller + "mutate -> user.UserRepository.incrementViolationCount", 1,
            caller + "methodReference -> user.UserRepository.delete", 1,
            caller + "update -> user.user UPDATE User u SET u.enabled=false", 1), fixture.writes);
    }

    @Test
    void scannerDistinguishesOwnedForeignAndUnmappedTables() {
        var fixture = new BoundaryScan();
        fixture.sql("user", "sample", "INSERT INTO users VALUES (?)");
        fixture.sql("user", "sample", "SELECT id FROM oauth_consents FOR UPDATE");
        fixture.sql("user", "sample", "DELETE FROM \u0060oauth_consents\u0060 WHERE id=?");
        fixture.sql("user", "sample", "INSERT INTO unknown_table VALUES (?)");
        assertEquals(Map.of(
            "sample -> consent.oauth_consents DELETE FROM \u0060oauth_consents\u0060 WHERE id=?", 1,
            "sample -> UNKNOWN.unknown_table INSERT INTO unknown_table VALUES (?)", 1), fixture.writes);
    }
}
