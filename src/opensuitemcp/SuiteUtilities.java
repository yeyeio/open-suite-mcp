package opensuitemcp;

import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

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

    // ---- Comparer (Line Diff) ----

    public static Map<String, Object> diffLines(String a, String b) {
        String[] la = (a == null ? "" : a).split("\\r?\\n", -1);
        String[] lb = (b == null ? "" : b).split("\\r?\\n", -1);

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
                "differences", diffs
        );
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
