package com.lanlink.util;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Zero-dependency JSON escaping and flat-object parsing utility.
 */
public final class JsonUtil {
    private JsonUtil() {}

    public static String escape(String text) {
        if (text == null) return "";
        StringBuilder sb = new StringBuilder(text.length() + 16);
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            switch (c) {
                case '\\': sb.append("\\\\"); break;
                case '"':  sb.append("\\\""); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        return sb.toString();
    }

    public static String str(String text) {
        return "\"" + escape(text) + "\"";
    }

    /** Joins already-serialised JSON values into an array. */
    public static String array(List<String> jsonValues) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < jsonValues.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append(jsonValues.get(i));
        }
        return sb.append("]").toString();
    }

    public static Map<String, String> parseFlatObject(String json) {
        Map<String, String> map = new HashMap<String, String>();
        if (json == null) return map;
        String t = json.trim();
        if (t.startsWith("{")) t = t.substring(1);
        if (t.endsWith("}")) t = t.substring(0, t.length() - 1);

        int len = t.length();
        int i = 0;
        while (i < len) {
            while (i < len && (t.charAt(i) == ' ' || t.charAt(i) == '\n'
                    || t.charAt(i) == '\r' || t.charAt(i) == '\t' || t.charAt(i) == ',')) {
                i++;
            }
            if (i >= len || t.charAt(i) != '"') break;
            int[] next = new int[1];
            String key = readQuoted(t, i, next);
            i = next[0];
            while (i < len && t.charAt(i) != ':') i++;
            i++;
            while (i < len && (t.charAt(i) == ' ' || t.charAt(i) == '\t'
                    || t.charAt(i) == '\n' || t.charAt(i) == '\r')) {
                i++;
            }
            if (i >= len) break;
            String val;
            if (t.charAt(i) == '"') {
                val = readQuoted(t, i, next);
                i = next[0];
            } else {
                int start = i;
                while (i < len && t.charAt(i) != ',' && t.charAt(i) != '}') i++;
                val = t.substring(start, i).trim();
            }
            map.put(key, val);
        }
        return map;
    }

    private static String readQuoted(String src, int startQuote, int[] nextIndex) {
        StringBuilder sb = new StringBuilder();
        int i = startQuote + 1;
        while (i < src.length()) {
            char c = src.charAt(i);
            if (c == '\\' && i + 1 < src.length()) {
                char n = src.charAt(i + 1);
                switch (n) {
                    case 'n': sb.append('\n'); i += 2; break;
                    case 'r': sb.append('\r'); i += 2; break;
                    case 't': sb.append('\t'); i += 2; break;
                    case 'b': sb.append('\b'); i += 2; break;
                    case 'f': sb.append('\f'); i += 2; break;
                    case '"': sb.append('"'); i += 2; break;
                    case '\\': sb.append('\\'); i += 2; break;
                    case '/': sb.append('/'); i += 2; break;
                    case 'u':
                        if (i + 5 < src.length() + 0 && i + 6 <= src.length()) {
                            try {
                                sb.append((char) Integer.parseInt(src.substring(i + 2, i + 6), 16));
                                i += 6;
                                break;
                            } catch (NumberFormatException ignored) { /* fall through to literal */ }
                        }
                        sb.append('u');
                        i += 2;
                        break;
                    default: sb.append(n); i += 2;
                }
            } else if (c == '"') {
                i++;
                break;
            } else {
                sb.append(c);
                i++;
            }
        }
        nextIndex[0] = i;
        return sb.toString();
    }
}
