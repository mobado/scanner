//! Python startup code read as code (src/modules/persistence/pycode.rs): words in comments and
//! strings are not code, and names built from pieces are still seen.

use scanner::modules::persistence::pycode::{dangers, tokens, Tok};

fn reasons(source: &str) -> Vec<&'static str> {
    let mut why: Vec<&'static str> = dangers(source).into_iter().map(|(_, why)| why).collect();
    why.dedup();
    why
}

#[test]
fn comments_strings_and_docstrings_are_not_code() {
    for harmless in [
        "# uses subprocess and exec( to start things\nimport sys",
        "import sys  # socket, urllib, base64\n",
        "path = '/run/socket'\nname = \"subprocess\"\n",
        "x = os.environ.get('SOCKET_PATH')\n",
        "\"\"\"This module does not call exec( or eval( and never imports socket.\"\"\"\nimport sys\n",
        "'''\nsubprocess.run(['x'])\n'''\nimport sys\n",
        "message = f'urlopen is not used {1 + 1}'\n",
        "import requests\n",
        "obj.exec(command)\nobj.eval\n",
    ] {
        assert!(dangers(harmless).is_empty(), "{harmless:?}: {:?}", dangers(harmless));
    }
}

#[test]
fn names_used_as_code_are_found() {
    for (code, why) in [
        ("exec(open('/tmp/x').read())", "runs text as code"),
        ("eval(payload)", "runs text as code"),
        ("compile(src, 'x', 'exec')", "runs text as code"),
        ("import subprocess", "starts programs"),
        ("os.system('id')", "starts programs"),
        ("os.popen('id').read()", "starts programs"),
        ("os.execv('/bin/sh', ['sh'])", "starts programs"),
        ("os.posix_spawn('/bin/sh', [], {})", "starts programs"),
        ("import pty; pty.spawn('/bin/sh')", "starts programs"),
        ("import socket", "talks to the network"),
        ("urllib.request.urlopen(u)", "talks to the network"),
        ("requests.get(u)", "talks to the network"),
        ("http.client.HTTPConnection(h)", "talks to the network"),
        ("import ctypes", "loads native code"),
        ("marshal.loads(blob)", "unpacks encoded data"),
        ("zlib.decompress(blob)", "unpacks encoded data"),
        ("base64.b64decode(blob)", "unpacks encoded data"),
        ("pickle.loads(blob)", "unpacks encoded data"),
        ("codecs.decode(x, 'rot13')", "unpacks encoded data"),
    ] {
        assert!(reasons(code).contains(&why), "{code}: {:?}", reasons(code));
    }
    assert!(dangers("import sys\nimport os\nprint(os.getcwd())\n").is_empty());
}

#[test]
fn names_built_from_pieces_are_found() {
    for code in [
        "__import__('sub' + 'process').call(['id'])",
        "getattr(os, 'sys' + 'tem')('id')",
        "getattr(__builtins__, 'ex' + 'ec')('x')",
        "__builtins__['exec']('x')",
        "globals()['__import__']('os')",
        "importlib.import_module(name)",
        "getattr(mod, ''.join(parts))",
        "setattr(obj, key, value)",
    ] {
        assert!(reasons(code).contains(&"picks what it uses while running"), "{code}: {:?}", reasons(code));
    }
    // named in clear in a string, the call says what it reaches
    assert!(reasons("__import__('subprocess')").contains(&"starts programs"));
    assert!(reasons("importlib.import_module('socket')").contains(&"talks to the network"));
    assert!(reasons("getattr(os, 'system')").contains(&"starts programs"));
    // and a harmless one is not
    assert!(dangers("__import__('_distutils_hack').add_shim()").is_empty());
    assert!(dangers("getattr(obj, 'name')").is_empty());
    // a name spelled with character codes
    assert!(reasons("''.join([chr(115), chr(121), chr(115)])").contains(&"builds text from character codes"));
    assert!(dangers("chr(65)").is_empty(), "one or two are an ordinary use");
}

#[test]
fn code_that_continues_over_several_lines_is_one_statement() {
    // the call is split by a backslash and by brackets, the string over a triple quote
    let source = "ex\\\nec = 1\nexec(\n    base64.b64decode(\n        '''abc\ndef'''\n    )\n)\n";
    let found = dangers(source);
    assert!(found.contains(&(2, "runs text as code")), "{found:?}");
    assert!(found.iter().any(|(_, why)| *why == "unpacks encoded data"), "{found:?}");
    // the line is where the name stands, also after a multi-line string
    let after = dangers("text = '''one\ntwo\nthree'''\nos.system('id')\n");
    assert_eq!(after, [(3, "starts programs")]);
}

#[test]
fn the_lexer_reads_strings_and_comments_as_python_does() {
    let kinds = |s: &str| tokens(s).into_iter().map(|t| t.tok).collect::<Vec<_>>();
    assert_eq!(kinds("x = r'a\\nb'"), [Tok::Name("x".into()), Tok::Op('='), Tok::Str("a\\nb".into())]);
    assert_eq!(kinds("b'x' 'y'"), [Tok::Str("x".into()), Tok::Str("y".into())]);
    // a quote inside the other kind, an escaped quote, and a # inside a string
    assert_eq!(
        kinds("\"it's\" 'a\\'b' '#x'"),
        [Tok::Str("it's".into()), Tok::Str("a\\'b".into()), Tok::Str("#x".into())]
    );
    // a comment ends at the line, and the line after is code
    assert_eq!(kinds("# gone\nname"), [Tok::Name("name".into())]);
    // never closed: the rest is the string, and nothing panics
    assert_eq!(
        kinds("a = 'open\nb"),
        [Tok::Name("a".into()), Tok::Op('='), Tok::Str("open".into()), Tok::Name("b".into())]
    );
    assert_eq!(kinds("s = '''open\nb"), [Tok::Name("s".into()), Tok::Op('='), Tok::Str("open\nb".into())]);
    for garbage in ["", "'", "\"\"\"", "\\", "1.2.3e", "\u{feff}", "é = 1", "(((", "\0\0"] {
        let _ = tokens(garbage);
        let _ = dangers(garbage);
    }
}
