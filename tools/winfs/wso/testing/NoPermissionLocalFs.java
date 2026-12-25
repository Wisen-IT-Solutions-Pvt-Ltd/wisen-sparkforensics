package wso.testing;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.fs.DelegateToFileSystem;

/** FileContext counterpart of NoPermissionLocalFileSystem (test-only, Windows without winutils). */
public class NoPermissionLocalFs extends DelegateToFileSystem {
  public NoPermissionLocalFs(URI uri, Configuration conf) throws IOException, URISyntaxException {
    super(uri, new NoPermissionLocalFileSystem(), conf, "file", false);
  }

  @Override
  public int getUriDefaultPort() {
    return -1;
  }
}
