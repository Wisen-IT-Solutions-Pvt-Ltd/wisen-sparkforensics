package wso.testing;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import org.apache.hadoop.fs.FileStatus;
import org.apache.hadoop.fs.Path;
import org.apache.hadoop.fs.RawLocalFileSystem;
import org.apache.hadoop.fs.permission.FsPermission;

/**
 * Test-only local file system for Windows hosts without winutils.exe/hadoop.dll:
 * POSIX permission calls are no-ops and directory listing avoids NativeIO.
 */
public class NoPermissionLocalFileSystem extends RawLocalFileSystem {
  @Override
  public void setPermission(Path p, FsPermission permission) throws IOException {}

  @Override
  public void setOwner(Path p, String username, String groupname) throws IOException {}

  @Override
  public FileStatus getFileLinkStatus(Path f) throws IOException {
    return getFileStatus(f);
  }

  @Override
  public boolean supportsSymlinks() {
    return false;
  }

  @Override
  public FileStatus[] listStatus(Path f) throws IOException {
    File local = pathToFile(f);
    if (!local.exists()) {
      throw new FileNotFoundException("File " + f + " does not exist");
    }
    if (local.isFile()) {
      return new FileStatus[] {getFileStatus(f)};
    }
    String[] names = local.list();
    if (names == null) {
      throw new IOException("Cannot list " + f);
    }
    List<FileStatus> out = new ArrayList<>();
    for (String name : names) {
      try {
        out.add(getFileStatus(new Path(f, name)));
      } catch (FileNotFoundException ignored) {
        // removed concurrently
      }
    }
    return out.toArray(new FileStatus[0]);
  }
}
