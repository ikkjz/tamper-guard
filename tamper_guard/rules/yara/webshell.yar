/*
 * tamper_guard YARA rules: webshell detection (v1.4.0)
 *
 * Each rule carries a `weight` meta (1..100); hits are summed together with the
 * regex/weight rules in rules/webshell.json and compared against
 * `webshell_threshold` (default 6).
 *
 * The file is hot-reloadable from the panel or `tg_ctl.py yara update`, and is
 * HMAC-signed (sha256 + hmac meta) like rules/webshell.json.
 *
 * Keep rules ASCII-only and compatible with YARA 4.x.
 */

rule php_eval_request_var
{
    meta:
        weight = 9
        desc = "eval() executes a superglobal request variable directly"
    strings:
        $r = /eval\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/ nocase
    condition:
        $r
}

rule php_eval_decode_chain
{
    meta:
        weight = 8
        desc = "eval() wraps a decode function (one-liner obfuscated webshell)"
    strings:
        $r = /eval\s*\(\s*@?\s*(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|convert_uudecode|hex2bin|strrev|urldecode|rawurldecode|stripslashes|pack)\s*\(/ nocase
    condition:
        $r
}

rule php_assert_request
{
    meta:
        weight = 8
        desc = "assert() executes a superglobal request variable"
    strings:
        $r = /assert\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/ nocase
    condition:
        $r
}

rule php_callable_from_request
{
    meta:
        weight = 8
        desc = "dynamic callable built from request parameter"
    strings:
        $r = /\$_(POST|GET|REQUEST|COOKIE)\s*\[[^\]]{0,60}\]\s*\(/ nocase
    condition:
        $r
}

rule php_system_request
{
    meta:
        weight = 9
        desc = "system/exec family executes a request variable"
    strings:
        $r = /(system|shell_exec|passthru|exec)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/ nocase
    condition:
        $r
}

rule php_preg_replace_e
{
    meta:
        weight = 8
        desc = "preg_replace with /e modifier"
    strings:
        $r = /preg_replace\s*\(\s*[\'"].{0,200}\/[a-z]*e[a-z]*[\'"]\s*,/ nocase
    condition:
        $r
}

rule php_dynamic_include_request
{
    meta:
        weight = 7
        desc = "include/require of a request variable or remote URL"
    strings:
        $r = /(include|require)(_once)?\s*\(?\s*(\$_(POST|GET|REQUEST|COOKIE)|[\'"](https?|ftp|php:\/\/input|data:\/\/|php:\/\/filter))/ nocase
    condition:
        $r
}

rule php_obfuscated_eval_split
{
    meta:
        weight = 7
        desc = "long base64 blob decoded then eval()'d (split payload form)"
    strings:
        $ev = /\beval\s*\(/ nocase
        $dec = /(base64_decode|gzinflate|gzuncompress|str_rot13|convert_uudecode|hex2bin)\s*\(/ nocase
        $blob = /[\'"][A-Za-z0-9+\/]{150,}={0,2}[\'"]/ nocase
    condition:
        $ev and $dec and $blob
}

rule php_webshell_known_tool
{
    meta:
        weight = 10
        desc = "markers of well-known webshell toolkits"
    strings:
        $a = "c99shell" nocase
        $b = "r57shell" nocase
        $c = "b374k" nocase
        $d = "WSOsetcookie" nocase
        $e = "Marshal::load" nocase
        $f = "PHPSPY" nocase
        $g = "weevely" nocase
        $h = "p0wny" nocase
        $i = "AntSword" nocase
    condition:
        any of them
}

rule php_webshell_uploader
{
    meta:
        weight = 5
        desc = "upload handler writing directly from $_FILES"
    strings:
        $a = /\bmove_uploaded_file\s*\(\s*\$_FILES/i
        $b = /\bfile_put_contents\s*\([^;]{0,160}\$_(POST|GET|REQUEST|COOKIE)/i
    condition:
        $a or $b
}

rule php_weak_eval
{
    meta:
        weight = 2
        desc = "weak signal: eval() present"
    strings:
        $a = /\beval\s*\(/ nocase
    condition:
        $a
}

rule jsp_runtime_exec
{
    meta:
        weight = 9
        desc = "JSP Runtime.exec with request parameter"
    strings:
        $r = /Runtime\.getRuntime\(\)\.exec\s*\(\s*request\.getParameter/ nocase
    condition:
        $r
}

rule jsp_defineclass_loader
{
    meta:
        weight = 5
        desc = "JSP dynamic class loading"
    strings:
        $a = /\bdefineClass\s*\(/ nocase
        $b = /ClassLoader/i
    condition:
        $a and $b
}

rule asp_eval_request
{
    meta:
        weight = 9
        desc = "ASP eval/execute with request variable"
    strings:
        $r = /\b(eval|execute(global)?)\s*\(\s*request\s*\(/ nocase
    condition:
        $r
}
