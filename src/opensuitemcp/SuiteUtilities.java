package opensuitemcp;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.regex.Pattern;

/**
 * Pure-JDK helpers for Decoder, Comparer, and Sequencer MCP tools.
 */
public final class SuiteUtilities {

    private SuiteUtilities() {}

    // ---- Decoder / Encoder / Hasher ----

    public static String transform(String op, String input) throws Exception {
        if (input == null) input = "";
        return switch (op.toLowerCase(Locale.ROOT)) {
            case "url_encode" -> URLEncoder.encode(input, StandardCharsets.UTF_8);
            case "url_decode" -> URLDecoder.decode(input, StandardCharsets.UTF_8);
            case "base64_encode" -> Base64.getEncoder().encodeToString(input.getBytes(StandardCharsets.UTF_8));
            case "base64_decode" -> new String(Base64.getDecoder().decode(input.trim()), StandardCharsets.UTF_8);
            case "base64url_encode" -> Base64.getUrlEncoder().withoutPadding().encodeToString(input.getBytes(StandardCharsets.UTF_8));
            case "base64url_decode" -> new String(Base64.getUrlDecoder().decode(padBase64(input.trim())), StandardCharsets.UTF_8);
            case "hex_encode" -> HexFormat.of().formatHex(input.getBytes(StandardCharsets.UTF_8));
            case "hex_decode" -> new String(HexFormat.of().parseHex(input.replaceAll("\\s+", "")), StandardCharsets.UTF_8);
            case "html_encode" -> htmlEncode(input);
            case "html_decode" -> htmlDecode(input);
            case "jwt_decode" -> decodeJwt(input.trim());
            case "md5" -> hash("MD5", input);
            case "sha1" -> hash("SHA-1", input);
            case "sha256" -> hash("SHA-256", input);
            case "sha512" -> hash("SHA-512", input);
            default -> throw new IllegalArgumentException("Unsupported operation: " + op);
        };
    }

    private static String padBase64(String s) {
        int rem = s.length() % 4;
        return rem == 0 ? s : s + "=".repeat(4 - rem);
    }

    private static String hash(String alg, String input) throws Exception {
        byte[] d = MessageDigest.getInstance(alg).digest(input.getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(d);
    }

    private static String htmlEncode(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '&' -> sb.append("&amp;");
                case '<' -> sb.append("&lt;");
                case '>' -> sb.append("&gt;");
                case '"' -> sb.append("&quot;");
                case '\'' -> sb.append("&#x27;");
                default -> sb.append(c);
            }
        }
        return sb.toString();
    }

    private static String htmlDecode(String s) {
        return s.replace("&quot;", "\"")
                .replace("&#x27;", "'")
                .replace("&#39;", "'")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&amp;", "&");
    }

    private static String decodeJwt(String token) {
        String[] parts = token.split("\\.");
        if (parts.length < 2) throw new IllegalArgumentException("Not a valid JWT (expected at least 2 dot-separated parts)");
        String header = new String(Base64.getUrlDecoder().decode(padBase64(parts[0])), StandardCharsets.UTF_8);
        String payload = new String(Base64.getUrlDecoder().decode(padBase64(parts[1])), StandardCharsets.UTF_8);
        Map<String, Object> out = Json.obj(
                "header", header,
                "payload", payload,
                "signature", parts.length > 2 ? parts[2] : ""
        );
        return Json.stringify(out);
    }

    // ---- Comparer (Line Diff with optional regex masks) ----

    public static Map<String, Object> diffLines(String a, String b) {
        return diffLines(a, b, List.of(), false);
    }

    public static Map<String, Object> diffLines(String a, String b, List<String> maskPatterns, boolean ignoreWhitespace) {
        String na = applyMasks(a == null ? "" : a, maskPatterns, ignoreWhitespace);
        String nb = applyMasks(b == null ? "" : b, maskPatterns, ignoreWhitespace);
        String[] la = na.split("\\r?\\n", -1);
        String[] lb = nb.split("\\r?\\n", -1);

        int max = Math.max(la.length, lb.length);
        List<Map<String, Object>> diffs = new ArrayList<>();
        int same = 0, changed = 0, added = 0, removed = 0;

        for (int i = 0; i < max; i++) {
            String sa = i < la.length ? la[i] : null;
            String sb = i < lb.length ? lb[i] : null;
            if (Objects.equals(sa, sb)) {
                same++;
            } else if (sa == null) {
                added++;
                if (diffs.size() < 200) diffs.add(Json.obj("line", i + 1, "type", "added", "b", sb));
            } else if (sb == null) {
                removed++;
                if (diffs.size() < 200) diffs.add(Json.obj("line", i + 1, "type", "removed", "a", sa));
            } else {
                changed++;
                if (diffs.size() < 200) diffs.add(Json.obj("line", i + 1, "type", "changed", "a", sa, "b", sb));
            }
        }

        return Json.obj(
                "identical", changed == 0 && added == 0 && removed == 0,
                "lines_a", la.length,
                "lines_b", lb.length,
                "same", same,
                "changed", changed,
                "added", added,
                "removed", removed,
                "masks_applied", maskPatterns != null ? maskPatterns.size() : 0,
                "differences", diffs
        );
    }

    private static String applyMasks(String text, List<String> masks, boolean ignoreWs) {
        String out = text;
        if (masks != null) {
            for (String regex : masks) {
                if (regex != null && !regex.isEmpty()) {
                    out = Pattern.compile(regex).matcher(out).replaceAll("<MASKED>");
                }
            }
        }
        if (ignoreWs) {
            out = out.replaceAll("[ \\t]+", " ");
        }
        return out;
    }

    // ---- Crypto & JWT (HMAC, AES, JWT Sign/Verify) ----

    public static Map<String, Object> hmac(String algorithm, String key, String input, String outputFormat) throws Exception {
        String jca = switch (algorithm.toUpperCase(Locale.ROOT)) {
            case "HS256", "HMACSHA256", "SHA256" -> "HmacSHA256";
            case "HS384", "HMACSHA384", "SHA384" -> "HmacSHA384";
            case "HS512", "HMACSHA512", "SHA512" -> "HmacSHA512";
            default -> throw new IllegalArgumentException("Unsupported HMAC algorithm: " + algorithm);
        };
        Mac mac = Mac.getInstance(jca);
        mac.init(new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), jca));
        byte[] sig = mac.doFinal(input.getBytes(StandardCharsets.UTF_8));
        String encoded = "base64url".equalsIgnoreCase(outputFormat)
                ? Base64.getUrlEncoder().withoutPadding().encodeToString(sig)
                : "base64".equalsIgnoreCase(outputFormat)
                ? Base64.getEncoder().encodeToString(sig)
                : HexFormat.of().formatHex(sig);
        return Json.obj("algorithm", jca, "format", outputFormat, "mac", encoded);
    }

    public static Map<String, Object> aesEncrypt(String mode, String keyBase64, String ivBase64, String plaintext) throws Exception {
        byte[] keyBytes = Base64.getDecoder().decode(keyBase64.trim());
        SecretKeySpec keySpec = new SecretKeySpec(keyBytes, "AES");
        boolean gcm = !"CBC".equalsIgnoreCase(mode);
        String transform = gcm ? "AES/GCM/NoPadding" : "AES/CBC/PKCS5Padding";
        byte[] iv;
        if (ivBase64 != null && !ivBase64.isBlank()) {
            iv = Base64.getDecoder().decode(ivBase64.trim());
        } else {
            iv = new byte[gcm ? 12 : 16];
            new SecureRandom().nextBytes(iv);
        }
        Cipher cipher = Cipher.getInstance(transform);
        if (gcm) {
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, new GCMParameterSpec(128, iv));
        } else {
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, new IvParameterSpec(iv));
        }
        byte[] ct = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
        return Json.obj(
                "mode", gcm ? "GCM" : "CBC",
                "iv_base64", Base64.getEncoder().encodeToString(iv),
                "ciphertext_base64", Base64.getEncoder().encodeToString(ct)
        );
    }

    public static Map<String, Object> aesDecrypt(String mode, String keyBase64, String ivBase64, String ciphertextBase64) throws Exception {
        byte[] keyBytes = Base64.getDecoder().decode(keyBase64.trim());
        byte[] iv = Base64.getDecoder().decode(ivBase64.trim());
        byte[] ct = Base64.getDecoder().decode(ciphertextBase64.trim());
        SecretKeySpec keySpec = new SecretKeySpec(keyBytes, "AES");
        boolean gcm = !"CBC".equalsIgnoreCase(mode);
        Cipher cipher = Cipher.getInstance(gcm ? "AES/GCM/NoPadding" : "AES/CBC/PKCS5Padding");
        if (gcm) {
            cipher.init(Cipher.DECRYPT_MODE, keySpec, new GCMParameterSpec(128, iv));
        } else {
            cipher.init(Cipher.DECRYPT_MODE, keySpec, new IvParameterSpec(iv));
        }
        byte[] pt = cipher.doFinal(ct);
        return Json.obj("mode", gcm ? "GCM" : "CBC", "plaintext", new String(pt, StandardCharsets.UTF_8));
    }

    public static Map<String, Object> jwtSign(String alg, String secret, String payloadJson, String headerJson) throws Exception {
        String normAlg = alg.toUpperCase(Locale.ROOT);
        String jca = switch (normAlg) {
            case "HS256" -> "HmacSHA256";
            case "HS384" -> "HmacSHA384";
            case "HS512" -> "HmacSHA512";
            default -> throw new IllegalArgumentException("Unsupported JWT HMAC algorithm: " + alg + " (use HS256, HS384, HS512)");
        };
        String hdr = (headerJson == null || headerJson.isBlank())
                ? "{\"alg\":\"" + normAlg + "\",\"typ\":\"JWT\"}"
                : headerJson.trim();
        String b64Hdr = Base64.getUrlEncoder().withoutPadding().encodeToString(hdr.getBytes(StandardCharsets.UTF_8));
        String b64Pay = Base64.getUrlEncoder().withoutPadding().encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
        String signingInput = b64Hdr + "." + b64Pay;
        Mac mac = Mac.getInstance(jca);
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), jca));
        String b64Sig = Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(signingInput.getBytes(StandardCharsets.UTF_8)));
        return Json.obj("algorithm", normAlg, "token", signingInput + "." + b64Sig);
    }

    public static Map<String, Object> jwtVerify(String token, String secret) throws Exception {
        String[] parts = token.trim().split("\\.");
        if (parts.length != 3) throw new IllegalArgumentException("JWT must have 3 dot-separated parts");
        String headerStr = new String(Base64.getUrlDecoder().decode(padBase64(parts[0])), StandardCharsets.UTF_8);
        String payloadStr = new String(Base64.getUrlDecoder().decode(padBase64(parts[1])), StandardCharsets.UTF_8);
        Map<String, Object> header = Json.parseObject(headerStr);
        String alg = String.valueOf(header.getOrDefault("alg", "")).toUpperCase(Locale.ROOT);
        String jca = switch (alg) {
            case "HS256" -> "HmacSHA256";
            case "HS384" -> "HmacSHA384";
            case "HS512" -> "HmacSHA512";
            default -> throw new IllegalArgumentException("Unsupported or non-HMAC JWT alg: " + alg);
        };
        Mac mac = Mac.getInstance(jca);
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), jca));
        byte[] expected = mac.doFinal((parts[0] + "." + parts[1]).getBytes(StandardCharsets.UTF_8));
        byte[] actual = Base64.getUrlDecoder().decode(padBase64(parts[2]));
        boolean valid = MessageDigest.isEqual(expected, actual);
        return Json.obj("valid", valid, "algorithm", alg, "header", headerStr, "payload", payloadStr);
    }

    // ---- Sequencer (Token Entropy & Randomness Analysis) ----

    public static Map<String, Object> analyzeTokens(List<String> tokens) {
        if (tokens == null || tokens.isEmpty()) {
            throw new IllegalArgumentException("Provide at least one token to analyze");
        }
        int count = tokens.size();
        Set<String> unique = new HashSet<>(tokens);
        int minLen = Integer.MAX_VALUE, maxLen = 0;
        long totalChars = 0;
        Map<Character, Long> freq = new HashMap<>();

        for (String t : tokens) {
            if (t == null) continue;
            int len = t.length();
            minLen = Math.min(minLen, len);
            maxLen = Math.max(maxLen, len);
            totalChars += len;
            for (int i = 0; i < len; i++) {
                freq.merge(t.charAt(i), 1L, Long::sum);
            }
        }

        double shannonPerChar = 0.0;
        if (totalChars > 0) {
            for (long c : freq.values()) {
                double p = (double) c / totalChars;
                shannonPerChar -= p * (Math.log(p) / Math.log(2.0));
            }
        }
        double avgLen = count > 0 ? (double) totalChars / count : 0.0;
        double estimatedTotalBits = shannonPerChar * avgLen;
        double maxPossibleBitsPerChar = freq.size() > 1 ? Math.log(freq.size()) / Math.log(2.0) : 0.0;

        String rating;
        if (unique.size() < count) {
            rating = "WEAK (duplicate tokens detected)";
        } else if (estimatedTotalBits >= 128) {
            rating = "EXCELLENT";
        } else if (estimatedTotalBits >= 64) {
            rating = "GOOD";
        } else if (estimatedTotalBits >= 32) {
            rating = "MODERATE";
        } else {
            rating = "WEAK";
        }

        return Json.obj(
                "sample_count", count,
                "unique_count", unique.size(),
                "duplicates", count - unique.size(),
                "min_length", minLen == Integer.MAX_VALUE ? 0 : minLen,
                "max_length", maxLen,
                "avg_length", Math.round(avgLen * 100.0) / 100.0,
                "charset_size", freq.size(),
                "shannon_bits_per_char", Math.round(shannonPerChar * 1000.0) / 1000.0,
                "max_bits_per_char", Math.round(maxPossibleBitsPerChar * 1000.0) / 1000.0,
                "estimated_bits_per_token", Math.round(estimatedTotalBits * 100.0) / 100.0,
                "rating", rating
        );
    }
}
