package io.aegis.passport.client;

import java.io.IOException;
import org.springframework.web.multipart.MultipartFile;

@FunctionalInterface
public interface ClientIconStorage {
    String storeClientIcon(MultipartFile file) throws IOException;
}
