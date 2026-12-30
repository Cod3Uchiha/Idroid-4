// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Locale;
import java.util.TreeSet;

/**
 * Pure-Java download, redirect validation, SHA-256 verification, and package compatibility
 * checks for in-app APK updates. Kept free of Android imports so tests/android/UpdateApkTest.java
 * runs it on a host JVM.
 */
final class UpdateApk {
    static final long MAX_APK_BYTES = 512L * 1024L * 1024L;
    static final int MAX_SHA256_BYTES = 4096;
    static final int MAX_REDIRECTS = 5;
    static final String APK_FILE = "idroid-update.apk";
    static final String PART_FILE = "idroid-update.apk.part";

    private static final int CONNECT_TIMEOUT_MS = 10_000;
    private static final int READ_TIMEOUT_MS = 30_000;
    private static final int COPY_BUFFER = 32 * 1024;

    private UpdateApk() { }

    interface Progress {
        void onProgress(long done, long total);
    }

    interface Cancelled {
        boolean isCancelled();
    }

    static final class CancelledException extends IOException {
        private static final long serialVersionUID = 1L;

        CancelledException() {
            super("download cancelled");
        }
    }

    static final class ChecksumMismatchException extends IOException {
        private static final long serialVersionUID = 1L;

        ChecksumMismatchException(String message) {
            super(message);
        }
    }

    enum CompatError {
        INVALID_METADATA,
        WRONG_PACKAGE,
        WRONG_VERSION,
        NOT_NEWER,
        MISSING_SIGNER,
        DIFFERENT_SIGNER
    }

    /**
     * Parses either a GitHub API asset digest ("sha256:&lt;64-hex&gt;") or the contents of a
     * sha256sum file ("&lt;64-hex&gt;  iDroid-beta.apk"). Returns lowercase hex or null.
     */
    static String parseSha256(String text) {
        if (text == null) return null;
        String trimmed = text.trim();
        if (trimmed.isEmpty()) return null;
        if (trimmed.regionMatches(true, 0, "sha256:", 0, 7)) {
            trimmed = trimmed.substring(7).trim();
            return isHex64(trimmed) ? trimmed.toLowerCase(Locale.ROOT) : null;
        }
        int end = 0;
        while (end < trimmed.length()) {
            char c = trimmed.charAt(end);
            if (Character.isWhitespace(c)) break;
            end++;
        }
        String token = trimmed.substring(0, end);
        return isHex64(token) ? token.toLowerCase(Locale.ROOT) : null;
    }

    private static boolean isHex64(String s) {
        if (s == null || s.length() != 64) return false;
        for (int i = 0; i < 64; i++) {
            char c = s.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) return false;
        }
        return true;
    }

    /**
     * Returns true only for HTTPS GitHub release URLs (initial request) or HTTPS
     * githubusercontent.com CDN targets (after redirect).
     */
    static boolean isAllowedUrl(String url, boolean allowCdn) {
        if (url == null || url.isEmpty()) return false;
        try {
            URI uri = new URI(url);
            if (!"https".equalsIgnoreCase(uri.getScheme())) return false;
            String userInfo = uri.getRawUserInfo();
            if (userInfo != null) return false;
            int port = uri.getPort();
            if (port != -1 && port != 443) return false;
            String host = uri.getHost();
            if (host == null) return false;
            String lowerHost = host.toLowerCase(Locale.ROOT);
            if (!lowerHost.matches("[a-z0-9.-]+")) return false;
            String path = uri.getRawPath();
            if (path == null || path.isEmpty()) return false;
            if ("github.com".equals(lowerHost)) {
                return path.startsWith("/" + UpdateSite.REPO + "/releases/download/");
            }
            if (allowCdn && lowerHost.endsWith(".githubusercontent.com")) {
                return true;
            }
            return false;
        } catch (URISyntaxException e) {
            return false;
        }
    }

    /** Resolves a redirect Location header against the current URL and enforces HTTPS allowlisting. */
    static String resolveRedirect(String currentUrl, String location) throws IOException {
        if (location == null || location.trim().isEmpty()) {
            throw new IOException("redirect without Location header");
        }
        try {
            URI next = new URI(currentUrl).resolve(location.trim());
            String resolved = next.toString();
            if (!isAllowedUrl(resolved, true)) {
                throw new IOException("refused redirect to disallowed URL");
            }
            return resolved;
        } catch (URISyntaxException | IllegalArgumentException e) {
            throw new IOException("invalid redirect URL", e);
        }
    }

    /**
     * Validates a 206 Content-Range header against the requested byte offset and returns
     * the total resource length, or -1 if the server reported "*".
     */
    static long parseContentRange(String header, long expectedStart) throws IOException {
        if (header == null) throw new IOException("missing Content-Range for HTTP 206");
        String trimmed = header.trim();
        if (!trimmed.regionMatches(true, 0, "bytes ", 0, 6)) {
            throw new IOException("unsupported Content-Range: " + trimmed);
        }
        String spec = trimmed.substring(6).trim();
        int slash = spec.indexOf('/');
        int dash = spec.indexOf('-');
        if (dash <= 0 || slash <= dash + 1) {
            throw new IOException("malformed Content-Range: " + trimmed);
        }
        long start;
        long end;
        try {
            start = Long.parseLong(spec.substring(0, dash).trim());
            end = Long.parseLong(spec.substring(dash + 1, slash).trim());
        } catch (NumberFormatException e) {
            throw new IOException("invalid Content-Range bounds: " + trimmed, e);
        }
        if (start != expectedStart || end < start) {
            throw new IOException("unexpected Content-Range: " + trimmed + " (expected start " + expectedStart + ")");
        }
        String totalPart = spec.substring(slash + 1).trim();
        if ("*".equals(totalPart)) return -1L;
        long total;
        try {
            total = Long.parseLong(totalPart);
        } catch (NumberFormatException e) {
            throw new IOException("invalid Content-Range total: " + trimmed, e);
        }
        if (total <= end || total > MAX_APK_BYTES) {
            throw new IOException("invalid Content-Range total size: " + total);
        }
        return total;
    }

    /** Fetches a small UTF-8 sidecar file (such as .sha256) with redirect validation. */
    static String fetchText(String url, String userAgent, int maxBytes) throws IOException {
        if (!isAllowedUrl(url, false)) {
            throw new IOException("disallowed URL");
        }
        HttpURLConnection conn = openWithRedirects(url, userAgent, 0L);
        try {
            int code = conn.getResponseCode();
            if (code == 404) return null;
            if (code != 200) throw new IOException("HTTP " + code);
            try (InputStream in = conn.getInputStream()) {
                return new String(readBounded(in, maxBytes), StandardCharsets.UTF_8);
            }
        } finally {
            conn.disconnect();
        }
    }

    private static byte[] readBounded(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[1024];
        int total = 0;
        for (int n; (n = in.read(buf)) != -1; ) {
            if (n == 0) continue;
            if (n > maxBytes - total) throw new IOException("response too large");
            out.write(buf, 0, n);
            total += n;
        }
        return out.toByteArray();
    }

    /**
     * Downloads the release APK with Range resume support, size validation, and mandatory
     * SHA-256 verification before atomically moving the partial file into place.
     */
    static void download(
            String url,
            File target,
            File part,
            long expectedSize,
            String expectedSha256,
            String userAgent,
            Progress progress,
            Cancelled cancelled) throws IOException {
        String sha = parseSha256(expectedSha256);
        if (sha == null) {
            throw new ChecksumMismatchException("missing SHA-256 digest");
        }
        if (expectedSize > MAX_APK_BYTES) {
            throw new IOException("update APK exceeds maximum allowed size");
        }
        if (!isAllowedUrl(url, false)) {
            throw new IOException("disallowed update URL");
        }
        File parent = target.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw new IOException("could not create update directory");
        }
        if (target.isFile()) {
            if ((expectedSize <= 0 || target.length() == expectedSize)
                    && sha.equals(sha256File(target, cancelled))) {
                if (progress != null) progress.onProgress(target.length(), target.length());
                return;
            }
            if (!target.delete() && target.exists()) {
                throw new IOException("could not replace stale update file");
            }
        }
        checkCancelled(cancelled);

        boolean retriedAfter416 = false;
        while (true) {
            long resumeFrom = part.isFile() ? part.length() : 0L;
            if (expectedSize > 0 && resumeFrom > expectedSize) {
                deleteQuietly(part);
                resumeFrom = 0L;
            }
            if (expectedSize > 0 && resumeFrom == expectedSize) {
                if (sha.equals(sha256File(part, cancelled))) {
                    moveAtomically(part, target);
                    if (progress != null) progress.onProgress(expectedSize, expectedSize);
                    return;
                }
                deleteQuietly(part);
                resumeFrom = 0L;
            }

            HttpURLConnection conn = openWithRedirects(url, userAgent, resumeFrom);
            try {
                int code = conn.getResponseCode();
                if (code == 416 && resumeFrom > 0 && !retriedAfter416) {
                    retriedAfter416 = true;
                    if (expectedSize > 0 && part.length() == expectedSize
                            && sha.equals(sha256File(part, cancelled))) {
                        moveAtomically(part, target);
                        if (progress != null) progress.onProgress(expectedSize, expectedSize);
                        return;
                    }
                    deleteQuietly(part);
                    continue;
                }
                boolean append;
                long total;
                long written;
                if (code == 206 && resumeFrom > 0) {
                    long rangeTotal = parseContentRange(conn.getHeaderField("Content-Range"), resumeFrom);
                    total = expectedSize > 0 ? expectedSize : rangeTotal;
                    if (expectedSize > 0 && rangeTotal > 0 && rangeTotal != expectedSize) {
                        throw new IOException("server size mismatch: " + rangeTotal + " != " + expectedSize);
                    }
                    append = true;
                    written = resumeFrom;
                } else if (code == 200) {
                    long contentLength = parseContentLength(conn.getHeaderField("Content-Length"));
                    if (contentLength > MAX_APK_BYTES) {
                        throw new IOException("update APK exceeds maximum allowed size");
                    }
                    if (expectedSize > 0 && contentLength > 0 && contentLength != expectedSize) {
                        throw new IOException("server size mismatch: " + contentLength + " != " + expectedSize);
                    }
                    total = expectedSize > 0 ? expectedSize : contentLength;
                    append = false;
                    written = 0L;
                } else {
                    throw new IOException("HTTP " + code);
                }

                if (progress != null) progress.onProgress(written, total);
                byte[] buf = new byte[COPY_BUFFER];
                try (InputStream in = conn.getInputStream();
                     FileOutputStream out = new FileOutputStream(part, append)) {
                    int n;
                    while ((n = in.read(buf)) != -1) {
                        checkCancelled(cancelled);
                        if (n == 0) continue;
                        if (written > MAX_APK_BYTES - n) {
                            deleteQuietly(part);
                            throw new IOException("update APK exceeds maximum allowed size");
                        }
                        if (total > 0 && written + n > total) {
                            deleteQuietly(part);
                            throw new IOException("update APK larger than expected");
                        }
                        out.write(buf, 0, n);
                        written += n;
                        if (progress != null) progress.onProgress(written, total);
                    }
                    out.getFD().sync();
                }

                if (total > 0 && written != total) {
                    throw new IOException("incomplete download: " + written + " of " + total + " bytes");
                }
                String actualSha = sha256File(part, cancelled);
                if (!sha.equals(actualSha)) {
                    deleteQuietly(part);
                    throw new ChecksumMismatchException("SHA-256 mismatch");
                }
                moveAtomically(part, target);
                if (progress != null) progress.onProgress(written, written);
                return;
            } finally {
                conn.disconnect();
            }
        }
    }

    private static HttpURLConnection openWithRedirects(String url, String userAgent, long rangeStart) throws IOException {
        String current = url;
        for (int hops = 0; hops <= MAX_REDIRECTS; hops++) {
            HttpURLConnection conn = (HttpURLConnection) new URL(current).openConnection();
            conn.setInstanceFollowRedirects(false);
            conn.setConnectTimeout(CONNECT_TIMEOUT_MS);
            conn.setReadTimeout(READ_TIMEOUT_MS);
            conn.setRequestProperty("User-Agent", userAgent);
            conn.setRequestProperty("Accept-Encoding", "identity");
            if (rangeStart > 0) {
                conn.setRequestProperty("Range", "bytes=" + rangeStart + "-");
            }
            int code = conn.getResponseCode();
            if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                String location = conn.getHeaderField("Location");
                conn.disconnect();
                current = resolveRedirect(current, location);
                continue;
            }
            return conn;
        }
        throw new IOException("too many redirects");
    }

    private static long parseContentLength(String header) {
        if (header == null) return -1L;
        try {
            long len = Long.parseLong(header.trim());
            return len >= 0 ? len : -1L;
        } catch (NumberFormatException e) {
            return -1L;
        }
    }

    /** Computes the lowercase SHA-256 hex digest of file, checking cancelled during reads. */
    static String sha256File(File file, Cancelled cancelled) throws IOException {
        MessageDigest md = sha256Digest();
        byte[] buf = new byte[COPY_BUFFER];
        try (InputStream in = new DigestInputStream(new FileInputStream(file), md)) {
            while (in.read(buf) != -1) {
                checkCancelled(cancelled);
            }
        }
        return toHex(md.digest());
    }

    /** Computes sorted, deduplicated lowercase SHA-256 hex fingerprints of DER signing certificates. */
    static String[] signerFingerprints(byte[][] certificates) {
        if (certificates == null || certificates.length == 0) return new String[0];
        TreeSet<String> set = new TreeSet<>();
        for (byte[] cert : certificates) {
            if (cert == null || cert.length == 0) continue;
            MessageDigest md = sha256Digest();
            set.add(toHex(md.digest(cert)));
        }
        return set.toArray(new String[0]);
    }

    /**
     * Checks that a downloaded APK is safe to install over the currently installed app.
     * Returns null if compatible, or a specific CompatError explaining the rejection.
     */
    static CompatError verifyCompatibility(
            String installedPackage,
            long installedVersionCode,
            String[] installedSigners,
            String apkPackage,
            String apkVersionName,
            long apkVersionCode,
            String expectedVersion,
            String[] apkSigners) {
        if (installedPackage == null || installedPackage.isEmpty()
                || apkPackage == null || apkPackage.isEmpty()
                || apkVersionName == null || apkVersionName.trim().isEmpty()) {
            return CompatError.INVALID_METADATA;
        }
        if (!installedPackage.equals(apkPackage)) {
            return CompatError.WRONG_PACKAGE;
        }
        if (expectedVersion != null && !expectedVersion.trim().isEmpty()) {
            if (!normalizeVersion(expectedVersion).equals(normalizeVersion(apkVersionName))) {
                return CompatError.WRONG_VERSION;
            }
        }
        if (apkVersionCode <= installedVersionCode) {
            return CompatError.NOT_NEWER;
        }
        if (installedSigners == null || installedSigners.length == 0
                || apkSigners == null || apkSigners.length == 0) {
            return CompatError.MISSING_SIGNER;
        }
        String[] inst = normalizeFingerprints(installedSigners);
        String[] next = normalizeFingerprints(apkSigners);
        if (inst.length == 0 || next.length == 0) {
            return CompatError.MISSING_SIGNER;
        }
        if (!Arrays.equals(inst, next)) {
            return CompatError.DIFFERENT_SIGNER;
        }
        return null;
    }

    private static String normalizeVersion(String v) {
        String s = v.trim();
        if (s.startsWith("v") || s.startsWith("V")) s = s.substring(1);
        return s;
    }

    private static String[] normalizeFingerprints(String[] input) {
        TreeSet<String> set = new TreeSet<>();
        for (String s : input) {
            if (s == null) continue;
            String t = s.trim().toLowerCase(Locale.ROOT);
            if (!t.isEmpty()) set.add(t);
        }
        return set.toArray(new String[0]);
    }

    private static MessageDigest sha256Digest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    static String toHex(byte[] bytes) {
        char[] out = new char[bytes.length * 2];
        final char[] hex = "0123456789abcdef".toCharArray();
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = hex[v >>> 4];
            out[i * 2 + 1] = hex[v & 0x0F];
        }
        return new String(out);
    }

    static void moveAtomically(File src, File dst) throws IOException {
        try {
            Files.move(src.toPath(), dst.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException ignored) {
            Files.move(src.toPath(), dst.toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
    }

    static void deleteQuietly(File file) {
        if (file != null && file.exists()) {
            //noinspection ResultOfMethodCallIgnored
            file.delete();
        }
    }

    private static void checkCancelled(Cancelled cancelled) throws CancelledException {
        if (cancelled != null && cancelled.isCancelled()) {
            throw new CancelledException();
        }
    }
}
