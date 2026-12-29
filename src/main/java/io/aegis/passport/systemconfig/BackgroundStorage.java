package io.aegis.passport.systemconfig;

import java.io.IOException;
import org.springframework.web.multipart.MultipartFile;

@FunctionalInterface
public interface BackgroundStorage {
    String storeBackground(MultipartFile file) throws IOException;
}
