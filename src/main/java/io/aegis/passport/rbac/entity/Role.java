package io.aegis.passport.rbac.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;

/**
 * A named bundle of permissions that can be assigned to users. Unlike the
 * original hardcoded role strings, roles here are first-class rows: admins can
 * create, edit and delete them and change their permission sets at runtime.
 * {@code builtin} roles are seeded and protected from deletion/renaming.
 */
@Entity
@Table(name = "roles")
@Getter
@Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class Role {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** Stable machine code, e.g. {@code admin}. Maps to {@code ROLE_<code>}. */
    @Column(unique = true, nullable = false, length = 50)
    private String code;

    @Column(nullable = false, length = 100)
    private String name;

    @Column(length = 255)
    private String description;

    /** Null identifies a platform role. Membership in an organization role ends on transfer. */
    @Column(name="organization_id", updatable=false)
    private Long organizationId;

    /** Seeded roles that cannot be deleted or renamed. */
    @Column(nullable = false)
    @Builder.Default
    private boolean builtin = false;

    @ManyToMany(fetch = FetchType.EAGER)
    @JoinTable(name = "role_permissions",
            joinColumns = @JoinColumn(name = "role_id"),
            inverseJoinColumns = @JoinColumn(name = "permission_id"))
    @Builder.Default
    private Set<Permission> permissions = new HashSet<>();

    @CreationTimestamp
    @Column(nullable = false, updatable = false)
    private Instant createdAt;

    @UpdateTimestamp
    @Column(nullable = false)
    private Instant updatedAt;
}
