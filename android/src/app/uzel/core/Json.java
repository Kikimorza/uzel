package app.uzel.core;

import org.json.JSONException;
import org.json.JSONObject;

/** Parses untrusted JSON with a nesting limit (org.json recurses and can overflow the stack). */
final class Json {
    static JSONObject parse(String s) throws JSONException {
        int depth = 0;
        boolean str = false, esc = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (str) {
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (c == '"') str = false;
            } else if (c == '"') str = true;
            else if (c == '{' || c == '[') {
                if (++depth > 16) throw new JSONException("too deep");
            } else if (c == '}' || c == ']') depth--;
        }
        return new JSONObject(s);
    }

    private Json() {}
}
