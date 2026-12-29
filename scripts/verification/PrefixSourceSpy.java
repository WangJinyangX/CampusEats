package campuseats.build;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import org.apache.maven.eventspy.AbstractEventSpy;
import org.apache.maven.execution.ExecutionEvent;
import org.eclipse.aether.RepositoryEvent;
import org.eclipse.aether.repository.RemoteRepository;

/** Read-only observer. Do not read credentials, system properties, payloads, or print repository URLs. */
public final class PrefixSourceSpy extends AbstractEventSpy {
    private final Map<String, Set<String>> effective = new TreeMap<>();
    private final Map<String, Set<String>> observed = new TreeMap<>();
    private final Map<String, Set<String>> downloaded = new TreeMap<>();
    private static final Set<String> IDS = Set.of("central", "maven-central");
    private static final Set<String> ORIGINS = Set.of("https://repo.maven.apache.org/maven2",
        "https://repo.maven.apache.org/maven2/", "https://repo1.maven.org/maven2", "https://repo1.maven.org/maven2/");
    private void register(Map<String, Set<String>> target, RemoteRepository repository) {
        if (repository == null || !IDS.contains(repository.getId())) return;
        String actual = repository.getUrl();
        // An unknown value never leaves memory, not even in the private receipt.
        target.computeIfAbsent(repository.getId(), key -> new TreeSet<>()).add(ORIGINS.contains(actual) ? actual : "unapproved");
    }
    @Override public synchronized void onEvent(Object event) {
        if (event instanceof ExecutionEvent e && e.getProject() != null) {
            e.getProject().getRemoteProjectRepositories().forEach(r -> register(effective, r));
            e.getProject().getRemotePluginRepositories().forEach(r -> register(effective, r));
        }
        if (event instanceof RepositoryEvent e && e.getRepository() instanceof RemoteRepository r) {
            // A resolving or unsuccessful event identifies the observed endpoint, not a successful transfer.
            register(observed, r);
            if (e.getException() == null && (e.getType() == RepositoryEvent.EventType.ARTIFACT_DOWNLOADED
                    || e.getType() == RepositoryEvent.EventType.METADATA_DOWNLOADED)) {
                register(downloaded, r);
            }
        }
    }
    @Override public synchronized void close() throws Exception {
        Path privateRoot = Path.of(System.getenv("CAMPUSEATS_MAVEN_PREFIX_PRIVATE")).toRealPath();
        StringBuilder receipt = new StringBuilder("campuseats-effective-repository-origins-v2\n");
        for (var pair : Map.of("effective",effective,"observed",observed,"downloaded",downloaded).entrySet()) {
            for (var row : pair.getValue().entrySet()) for (String origin : row.getValue())
                receipt.append(pair.getKey()).append('\t').append(row.getKey()).append('\t').append(origin).append('\n');
        }
        Files.writeString(privateRoot.resolve("effective-origins.tsv"),receipt.toString(),StandardCharsets.UTF_8,
                StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE);
    }
}
