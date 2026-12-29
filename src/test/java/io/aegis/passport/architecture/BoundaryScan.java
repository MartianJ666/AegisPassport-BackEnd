package io.aegis.passport.architecture;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.regex.Pattern;
import org.springframework.asm.*;

/** Reads compiled application classes without loading them or starting Spring. */
final class BoundaryScan {
    private static final String ROOT = "io/aegis/passport/";
    private static final int API = Opcodes.ASM9;
    private static final Pattern TYPE = Pattern.compile(ROOT + "([a-z][a-z0-9_]*)/(?:[\\w$]+/)*[\\w$]+");
    private static final Pattern SQL = Pattern.compile(
        "(?i)\\b(insert(?:\\s+ignore)?\\s+into|replace\\s+into|merge\\s+into|delete\\s+from|truncate\\s+table|update)" +
        "\\s+([\\w.$]+)(?:\\s+(?:as\\s+)?\\w+)?(?=\\s+(?:set|values?|select|where|using|order|limit)\\b|\\s*\\(|\\s*$|;)");
    private static final Set<String> COLLECTION_WRITES = Set.of(
        "add","addAll","clear","remove","removeAll","removeIf","retainAll","replaceAll","put","putAll","set");
    static final Map<String,String> OWNERS = owners();

    private static Map<String,String> owners() {
        Map<String,String> map = new HashMap<>();
        for (String group : List.of(
                "user users user_roles",
                "rbac roles permissions role_permissions user_permissions",
                "organization organizations",
                "client oauth_clients access_review access_change",
                "oauth signing_keys oauth_client_accounts issued_token_deadline oauth_grant_key oauth_grant oauth_grant_used oauth_grant_event oauth_flow_ticket",
                "consent oauth_consents",
                "apikey api_keys key_request",
                "session auth_sessions",
                "security user_entities user_credentials session_proof recovery_code identity_notice",
                "audit audit_logs", "systemconfig system_config", "announcement announcements", "email email_config",
                "external external_identities external_auth_transactions",
                "integration lifecycle_change app_receipt delivery_attempt")) {
            String[] words = group.split(" ");
            for (int i=1;i<words.length;i++)
                if (map.put(words[i],words[0])!=null) throw new IllegalStateException("Duplicate table " + words[i]);
        }
        return Map.copyOf(map);
    }

    final Map<String, Set<String>> graph = new TreeMap<>();
    final Map<String, Set<String>> evidence = new TreeMap<>();
    final Map<String, Integer> writes = new TreeMap<>();
    private final Map<String,String> entities = new HashMap<>();
    private final Set<String> modifying = new HashSet<>();
    private final Set<String> repositories = new HashSet<>();

    static String owner(String path) {
        if (!path.startsWith(ROOT)) return null;
        String shortName = path.substring(ROOT.length());
        int slash = shortName.indexOf('/');
        return slash < 0 ? null : shortName.substring(0, slash);
    }
    private static String name(String path) {
        return path.substring(ROOT.length()).replace('/','.');
    }

    static BoundaryScan inspect(Path classes) throws IOException {
        var scan = new BoundaryScan();
        try (var files = Files.walk(classes.resolve(ROOT))) {
            var readers = new ArrayList<ClassReader>();
            for (var path : files.filter(p -> p.toString().endsWith(".class")).sorted().toList()) {
                var reader = new ClassReader(Files.readAllBytes(path));
                readers.add(reader);
                scan.catalog(reader);
            }
            for (var reader : readers) scan.read(reader);
        }
        return scan;
    }

    void catalog(ClassReader reader) {
        String className = reader.getClassName();
        if (Arrays.stream(reader.getInterfaces()).anyMatch(it -> it.startsWith("org/springframework/data/")
                && it.endsWith("Repository"))) repositories.add(className);
        reader.accept(new ClassVisitor(API) {
            @Override public AnnotationVisitor visitAnnotation(String type, boolean visible) {
                if (type.equals("Ljakarta/persistence/Entity;")) {
                    entities.put(className, owner(className));
                    entities.put(className.substring(className.lastIndexOf('/')+1).toLowerCase(Locale.ROOT),owner(className));
                }
                return null;
            }
            @Override public MethodVisitor visitMethod(int flags,String method,String descriptor,String signature,String[] thrown) {
                return new MethodVisitor(API) {
                    @Override public AnnotationVisitor visitAnnotation(String type, boolean visible) {
                        if (type.equals("Lorg/springframework/data/jpa/repository/Modifying;"))
                            modifying.add(className + "#" + method);
                        return null;
                    }
                };
            }
        }, ClassReader.SKIP_CODE | ClassReader.SKIP_FRAMES | ClassReader.SKIP_DEBUG);
    }

    void read(ClassReader reader) {
        String source = reader.getClassName();
        String from = owner(source);
        if (from == null) return;
        var dependencies = graph.computeIfAbsent(from,k -> new TreeSet<>());
        // Include field descriptors, annotations and generic signatures as well as method calls.
        for (int i=1; i<reader.getItemCount(); i++) {
            int item = reader.getItem(i);
            if (item == 0 || reader.readByte(item-1) != 1) continue;
            // Class names and generic signatures are ASCII within a CONSTANT_Utf8.
            var descriptor = new String(reader.readBytes(item + 2, reader.readUnsignedShort(item)),
                                        java.nio.charset.StandardCharsets.ISO_8859_1);
            var match = TYPE.matcher(descriptor);
            while(match.find()) {
                String target = match.group(1);
                if (from.equals(target)) continue;
                dependencies.add(target);
                evidence.computeIfAbsent(from+"->"+target,k -> new TreeSet<>()).add(name(source));
            }
        }
        reader.accept(new ClassVisitor(API) {
            @Override public MethodVisitor visitMethod(int flags,String method,String descriptor,String signature,String[] thrown) {
                String caller = name(source) + "#" + method;
                return new MethodVisitor(API) {
                    String collection;
                    @Override public void visitLineNumber(int number, Label start) { collection = null; }
                    @Override public void visitLdcInsn(Object value) {
                        if(value instanceof String sql) sql(from,caller,sql);
                    }
                    @Override public void visitInvokeDynamicInsn(String method,String desc,Handle bootstrap,Object... args) {
                        for (Object arg : args) {
                            if (arg instanceof String value) sql(from,caller,value);
                            if (arg instanceof Handle h) {
                                String target = h.getOwner();
                                // javac lowers bound references such as users::delete to CrudRepository.
                                // The call-site descriptor retains the actual captured repository.
                                if (target.startsWith("org/springframework/data/")) {
                                    for (Type capture : Type.getArgumentTypes(desc)) {
                                        if (capture.getSort() == Type.OBJECT && repositories.contains(capture.getInternalName())) {
                                            target = capture.getInternalName();
                                            break;
                                        }
                                    }
                                }
                                call(target, h.getName(), h.getDesc());
                            }
                        }
                    }
                    @Override public AnnotationVisitor visitAnnotation(String type,boolean visible) {
                        if (!type.endsWith("/Query;")) return null;
                        return new AnnotationVisitor(API) {
                            @Override public void visit(String key,Object value) {
                                if (value instanceof String query) sql(from,caller,query);
                            }
                        };
                    }
                    @Override public void visitFieldInsn(int opcode, String target, String field, String desc) {
                        if (opcode == Opcodes.PUTFIELD && entities.containsKey(target) && !from.equals(owner(target)))
                            write(caller, name(target) + "." + field);
                    }
                    @Override public void visitMethodInsn(int op,String target,String called,String desc,boolean itf) {
                        call(target,called,desc);
                    }
                    private void call(String target,String called,String desc) {
                        String to = owner(target);
                        if (collection != null && target.startsWith("java/util/") && COLLECTION_WRITES.contains(called)) {
                            write(caller,collection+"."+called);
                            collection = null;
                        }
                        if (to == null || to.equals(from)) return;
                        if ((repositories.contains(target) || target.endsWith("Repository"))
                                && (called.startsWith("save") || called.startsWith("delete") || called.equals("flush")
                                || called.startsWith("remove") || modifying.contains(target + "#" + called)))
                            write(caller,name(target)+"."+called);
                        if (entities.containsKey(target)) {
                            if (called.startsWith("set")) write(caller,name(target)+"."+called);
                            if (called.startsWith("get") && desc.startsWith("()Ljava/util/"))
                                collection = name(target)+"."+called;
                        }
                    }
                };
            }
        },ClassReader.SKIP_FRAMES);
    }

    private void write(String caller,String operation) {
        writes.merge(caller+" -> "+operation,1,Integer::sum);
    }

    void sql(String from,String caller,String query) {
        var match = SQL.matcher(query.replace("\u0060","").replace("\"",""));
        while (match.find()) {
            String table = match.group(2).toLowerCase(Locale.ROOT);
            table = table.substring(table.lastIndexOf('.') + 1);
            String to = OWNERS.getOrDefault(table,entities.get(table));
            if (!from.equals(to))
                write(caller, (to == null ? "UNKNOWN" : to) + "." + table + " " + query.strip().replaceAll("\\s+", " "));
        }
    }

    static Set<String> cyclicEdges(Map<String, Set<String>> graph) {
        Set<String> result = new TreeSet<>();
        graph.forEach((from, targets) -> {
            for (String to : targets) {
                Set<String> visited = new HashSet<>();
                var queue = new ArrayDeque<>(List.of(to));
                while (!queue.isEmpty()) {
                    String next = queue.removeFirst();
                    if (from.equals(next)) {
                        result.add(from+"->"+to);
                        break;
                    }
                    if (visited.add(next)) queue.addAll(graph.getOrDefault(next,Set.of()));
                }
            }
        });
        return result;
    }
}
