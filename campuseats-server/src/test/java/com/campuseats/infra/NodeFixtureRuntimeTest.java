package com.campuseats.infra;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

final class NodeFixtureRuntimeTest {
  @TempDir Path temp;

  @Test
  void rejectsUnsetRelativeMissingAndWrongExecutable() throws Exception {
    assertThrows(IOException.class, () -> NodeClusterFixture.runtime(null));
    assertThrows(IOException.class, () -> NodeClusterFixture.runtime("node"));
    assertThrows(IOException.class, () -> NodeClusterFixture.runtime(temp.resolve("node").toString()));
    var wrong = temp.resolve("not-node.exe");
    Files.createFile(wrong);
    assertThrows(IOException.class, () -> NodeClusterFixture.runtime(wrong.toString()));
  }

  @Test
  void bindsOnlyTheCanonicalExecutableWithoutLaunchingIt() throws Exception {
    var node = temp.resolve(System.getProperty("os.name").startsWith("Windows") ? "node.exe" : "node");
    Files.createFile(node);
    if (!Files.isExecutable(node) && !node.toFile().setExecutable(true, true)) {
      throw new IOException("Could not create a private fixture executable");
    }
    assertEquals(node.toRealPath(), NodeClusterFixture.runtime(node.toString()));
  }
}
