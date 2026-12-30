// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;

public class UpdateApkTest {
    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    public static void main(String[] args) throws Exception {
        String sampleSha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

        // parseSha256
        check(sampleSha.equals(UpdateApk.parseSha256("sha256:" + sampleSha.toUpperCase())), "api digest uppercase");
        check(sampleSha.equals(UpdateApk.parseSha256("  sha256:" + sampleSha + "  ")), "api digest trim");
        check(sampleSha.equals(UpdateApk.parseSha256(sampleSha + "  iDroid-beta.apk\n")), "sha256sum format");
        check(sampleSha.equals(UpdateApk.parseSha256(sampleSha)), "bare hex");
        for (String bad : new String[]{null, "", "   ", "sha256:", "md5:" + sampleSha,
                sampleSha.substring(0, 63), sampleSha + "a",
                "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"}) {
            check(UpdateApk.parseSha256(bad) == null, "expected null for: " + bad);
        }

        // isAllowedUrl
        String assetUrl = "https://github.com/tiann/iDroid/releases/download/v0.14.1/iDroid-v0.14.1.apk";
        String cdnUrl = "https://release-assets.githubusercontent.com/github-production-release-asset/123/abc";
        check(UpdateApk.isAllowedUrl(assetUrl, false), "github asset allowed");
        check(UpdateApk.isAllowedUrl(assetUrl, true), "github asset allowed with cdn");
        check(!UpdateApk.isAllowedUrl(cdnUrl, false), "cdn disallowed on initial request");
        check(UpdateApk.isAllowedUrl(cdnUrl, true), "cdn allowed on redirect");
        for (String bad : new String[]{
                null, "",
                "http://github.com/tiann/iDroid/releases/download/v0.14.1/iDroid-v0.14.1.apk",
                "https://github.com/other/iDroid/releases/download/v0.14.1/iDroid-v0.14.1.apk",
                "https://github.com/tiann/iDroid/releases/tag/v0.14.1",
                "https://user@github.com/tiann/iDroid/releases/download/v0.14.1/iDroid-v0.14.1.apk",
                "https://github.com:8443/tiann/iDroid/releases/download/v0.14.1/iDroid-v0.14.1.apk",
                "https://githubusercontent.com.evil.example/asset.apk",
                "https://evil.example/iDroid.apk"
        }) {
            check(!UpdateApk.isAllowedUrl(bad, true), "expected disallowed URL: " + bad);
        }

        // resolveRedirect
        check(cdnUrl.equals(UpdateApk.resolveRedirect(assetUrl, cdnUrl)), "valid cdn redirect");
        expectIo(() -> UpdateApk.resolveRedirect(assetUrl, null), "missing location");
        expectIo(() -> UpdateApk.resolveRedirect(assetUrl, "http://release-assets.githubusercontent.com/a"), "http downgrade");
        expectIo(() -> UpdateApk.resolveRedirect(assetUrl, "https://evil.example/a.apk"), "disallowed redirect host");

        // parseContentRange
        check(UpdateApk.parseContentRange("bytes 100-199/200", 100) == 200L, "exact range");
        check(UpdateApk.parseContentRange("bytes 0-9/*", 0) == -1L, "wildcard total");
        expectIo(() -> UpdateApk.parseContentRange(null, 0), "null content range");
        expectIo(() -> UpdateApk.parseContentRange("items 0-9/10", 0), "non-bytes unit");
        expectIo(() -> UpdateApk.parseContentRange("bytes 99-199/200", 100), "wrong start");
        expectIo(() -> UpdateApk.parseContentRange("bytes 100-99/200", 100), "end before start");
        expectIo(() -> UpdateApk.parseContentRange("bytes 100-200/200", 100), "total <= end");
        expectIo(() -> UpdateApk.parseContentRange("bytes 0-1/" + (UpdateApk.MAX_APK_BYTES + 1), 0), "oversize total");

        // sha256File & cancellation
        File tmpDir = Files.createTempDirectory("update-apk-test").toFile();
        try {
            File f = new File(tmpDir, "payload.bin");
            byte[] data = "iDroid update payload".getBytes(StandardCharsets.UTF_8);
            try (FileOutputStream out = new FileOutputStream(f)) {
                out.write(data);
            }
            String expected = UpdateApk.toHex(MessageDigest.getInstance("SHA-256").digest(data));
            check(expected.equals(UpdateApk.sha256File(f, null)), "sha256File mismatch");
            boolean cancelled = false;
            try {
                UpdateApk.sha256File(f, () -> true);
            } catch (UpdateApk.CancelledException e) {
                cancelled = true;
            }
            check(cancelled, "sha256File must honor cancellation");

            // download rejects missing checksum and disallowed URLs before touching network
            File target = new File(tmpDir, UpdateApk.APK_FILE);
            File part = new File(tmpDir, UpdateApk.PART_FILE);
            boolean threwChecksum = false;
            try {
                UpdateApk.download(assetUrl, target, part, 0, null, "iDroid/0.14.1", null, null);
            } catch (UpdateApk.ChecksumMismatchException e) {
                threwChecksum = true;
            }
            check(threwChecksum, "download must reject missing checksum");
            expectIo(() -> UpdateApk.download("https://evil.example/a.apk", target, part, 0, expected, "iDroid/0.14.1", null, null),
                    "download must reject disallowed URL");

            // signerFingerprints deduplicates and sorts
            byte[] c1 = "cert-b".getBytes(StandardCharsets.UTF_8);
            byte[] c2 = "cert-a".getBytes(StandardCharsets.UTF_8);
            String[] fps = UpdateApk.signerFingerprints(new byte[][]{c1, c2, c1});
            check(fps.length == 2, "expected 2 unique fingerprints");
            check(fps[0].compareTo(fps[1]) < 0, "fingerprints must be sorted");
            check(UpdateApk.signerFingerprints(null).length == 0, "null certs empty");
            check(UpdateApk.signerFingerprints(new byte[][]{}).length == 0, "empty certs empty");

            // verifyCompatibility
            String[] sA = new String[]{"aa", "bb"};
            String[] sAReordered = new String[]{"BB", "aa"};
            String[] sB = new String[]{"aa", "cc"};
            check(UpdateApk.verifyCompatibility("dev.idroid.panel", 10, sA,
                    "dev.idroid.panel", "0.14.2", 11, "0.14.2", sAReordered) == null, "valid upgrade");
            check(UpdateApk.verifyCompatibility("dev.idroid.panel", 10, sA,
                    "dev.idroid.panel", "0.14.2", 11, "v0.14.2", sA) == null, "v-prefix normalized");
            check(UpdateApk.verifyCompatibility("dev.idroid.panel", 10, sA,
                    "com.evil.app", "0.14.2", 11, "0.14.2", sA) == UpdateApk.CompatError.WRONG_PACKAGE, "wrong package");
            check(UpdateApk.verifyCompatibility("dev.idroid.panel", 10, sA,
                    "dev.idroid.panel", "0.14.1", 11, "0.14.2", sA) == UpdateApk.CompatError.WRONG_VERSION, "wrong version");
            check(UpdateApk.verifyCompatibility("dev.idroid.panel", 10, sA,
                    "dev.idroid.panel", "0.14.2", 10, "0.14.2", sA) == UpdateApk.CompatError.NOT_NEWER, "same versionCode");
            check(UpdateApk.verifyCompatibility("dev.idroid.panel", 10, sA,
                    "dev.idroid.panel", "0.14.2", 9, "0.14.2", sA) == UpdateApk.CompatError.NOT_NEWER, "downgrade");
            check(UpdateApk.verifyCompatibility("dev.idroid.panel", 10, new String[0],
                    "dev.idroid.panel", "0.14.2", 11, "0.14.2", sA) == UpdateApk.CompatError.MISSING_SIGNER, "missing installed signer");
            check(UpdateApk.verifyCompatibility("dev.idroid.panel", 10, sA,
                    "dev.idroid.panel", "0.14.2", 11, "0.14.2", new String[0]) == UpdateApk.CompatError.MISSING_SIGNER, "missing apk signer");
            check(UpdateApk.verifyCompatibility("dev.idroid.panel", 10, sA,
                    "dev.idroid.panel", "0.14.2", 11, "0.14.2", sB) == UpdateApk.CompatError.DIFFERENT_SIGNER, "different signer");
            check(UpdateApk.verifyCompatibility("dev.idroid.panel", 10, sA,
                    "dev.idroid.panel", "", 11, "0.14.2", sA) == UpdateApk.CompatError.INVALID_METADATA, "empty apk version");
        } finally {
            File[] children = tmpDir.listFiles();
            if (children != null) {
                for (File child : children) {
                    //noinspection ResultOfMethodCallIgnored
                    child.delete();
                }
            }
            //noinspection ResultOfMethodCallIgnored
            tmpDir.delete();
        }
        System.out.println("UpdateApk OK");
    }

    private interface IoRunnable {
        void run() throws IOException;
    }

    private static void expectIo(IoRunnable r, String label) {
        try {
            r.run();
        } catch (IOException e) {
            return;
        }
        throw new AssertionError("expected IOException for: " + label);
    }
}
