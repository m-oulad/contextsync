"""Tests for contextsync. Everything runs in temporary directories, offline.

Fake credentials are assembled from pieces so that secret scanners (including
GitHub push protection) do not mistake this file for a leak.

No test touches the real clipboard: ProjectTestCase replaces the only function
contextsync uses to start other programs with one that fails the test.
"""

from __future__ import annotations

import contextlib
import io
import os
import re
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

import contextsync

AWS_KEY = "AKIA" + "Z7QXN4T2RKPLM8VB"
GITHUB_TOKEN = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
OPENAI_KEY = "sk-" + "proj-Ab12Cd34Ef56Gh78Ij90Kl12"
STRIPE_KEY = "sk_" + "live_4eC39HqLyjWDarjtT1zdp7dc"
SLACK_TOKEN = "xoxb-" + "123456789012-abcdefGHIJKL"
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "dozjgNryP4J3jVmNHl0w5N"
PRIVATE_KEY = "\n".join(
    ("-----BEGIN RSA " + "PRIVATE KEY-----", "MIIEpAIBAAKCAQEA" * 4, "-----END RSA PRIVATE KEY-----")
)


class ProjectTestCase(unittest.TestCase):
    """Provides a temporary project directory and helpers."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.root = self.base / "demo"
        self.root.mkdir()
        # contextsync starts programs only for the clipboard. Tests that need a
        # result replace this mock; every other call is an error.
        self.clipboard_run = mock.Mock(side_effect=AssertionError("real clipboard access"))
        fake_subprocess = types.SimpleNamespace(
            run=self.clipboard_run,
            DEVNULL=subprocess.DEVNULL,
            SubprocessError=subprocess.SubprocessError,
        )
        patcher = mock.patch.object(contextsync, "subprocess", fake_subprocess)
        patcher.start()
        self.addCleanup(patcher.stop)

    def write(self, relative: str, content: "str | bytes" = "x\n") -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
        return path

    def scanned(self) -> list[str]:
        return [file.path for file in contextsync.scan_project(self.root).files]

    def analyze(self) -> contextsync.ProjectInfo:
        return contextsync.analyze_project(contextsync.scan_project(self.root))

    def run_cli(self, *arguments: str) -> tuple[int, str, str]:
        """Run main() against the project and return (exit code, stdout, stderr)."""
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            try:
                code = contextsync.main([str(self.root), *arguments])
            except SystemExit as error:
                code = int(error.code or 0)
        return code, stdout.getvalue(), stderr.getvalue()

    def generate(self, *arguments: str) -> str:
        code, _, stderr = self.run_cli("--force", *arguments)
        self.assertEqual(code, 0, stderr)
        return (self.root / contextsync.DEFAULT_OUTPUT).read_text(encoding="utf-8")


class ScannerTests(ProjectTestCase):
    def test_basic_scan_is_recursive_and_sorted(self) -> None:
        for path in ("b.py", "a.py", "src/z.py", "src/deep/er/m.py", ".editorconfig"):
            self.write(path)
        self.assertEqual(
            self.scanned(), [".editorconfig", "a.py", "b.py", "src/deep/er/m.py", "src/z.py"]
        )

    def test_default_directories_are_excluded(self) -> None:
        required = (
            ".git node_modules __pycache__ .venv venv env dist build .next .nuxt .idea .vscode "
            "coverage vendor .cache .mypy_cache .pytest_cache"
        ).split()
        for name in required:
            self.write(f"{name}/inside.py")
            self.write(f"packages/one/{name}/inside.py")
        self.write("keep.py")
        self.assertEqual(self.scanned(), ["keep.py"])

    def test_sensitive_filenames_are_excluded(self) -> None:
        names = (
            ".env .env.local .env.production prod.env server.key cert.pem store.p12 store.pfx "
            "id_rsa id_ed25519 credentials.json secrets.yaml .npmrc .netrc prod.tfvars "
            "terraform.tfstate ca.crt SERVER.KEY .env-prod .env_prod .flaskenv env.local "
            "password.txt db_password.txt api_token.txt auth.json kubeconfig.yaml .s3cfg "
            "app-firebase-adminsdk-1.json vpn.ovpn .bash_history passwords.csv"
        ).split()
        for name in names:
            self.write(f"config/{name}")
        self.write("config/environment.py")
        self.write("config/keys.py")
        self.write("config/env.d.ts")
        self.write("secrets/db.txt")
        self.assertEqual(
            self.scanned(), ["config/env.d.ts", "config/environment.py", "config/keys.py"]
        )

    def test_binary_files_are_excluded_by_name_and_by_content(self) -> None:
        for name in ("logo.png", "movie.mp4", "data.sqlite3", "a.zip", "lib.dll", "m.pyc"):
            self.write(name)
        self.write("unknown.xyz", b"text\x00\x01\x02")
        self.write("real.py")
        self.assertEqual(self.scanned(), ["real.py"])

    def test_binary_data_with_a_source_extension_is_not_embedded(self) -> None:
        self.write("disguised.py", b"binary-marker\x00\x01\x02")
        self.write("real.py")
        text = self.generate()
        self.assertNotIn("binary-marker", text)
        self.assertIn("binary or generated (1)", text)

    def test_generated_and_lock_files_are_excluded(self) -> None:
        for name in ("package-lock.json", "yarn.lock", "app.min.js", "app.js.map", "debug.log"):
            self.write(name)
        self.write("app.js")
        self.assertEqual(self.scanned(), ["app.js"])

    def test_unreadable_entries_do_not_stop_the_scan(self) -> None:
        self.write("good.py")
        self.write("bad.cfg")
        self.write("locked/inner.py")
        real_open, real_scandir = open, os.scandir

        def fake_open(path, *args, **kwargs):
            if str(path).endswith("bad.cfg"):
                raise PermissionError(13, "denied")
            return real_open(path, *args, **kwargs)

        def fake_scandir(path):
            if str(path).endswith("locked"):
                raise PermissionError(13, "denied")
            return real_scandir(path)

        with mock.patch("builtins.open", fake_open), mock.patch("os.scandir", fake_scandir):
            result = contextsync.scan_project(self.root)
        self.assertEqual([file.path for file in result.files], ["good.py"])
        self.assertEqual(result.excluded["unreadable"], 1)
        self.assertEqual(result.skipped_dirs["unreadable"], 1)

    def test_file_limit_is_reported(self) -> None:
        for index in range(5):
            self.write(f"f{index}.py")
        with mock.patch.object(contextsync, "MAX_SCANNED_FILES", 3):
            result = contextsync.scan_project(self.root)
        self.assertTrue(result.truncated)
        self.assertEqual(result.scanned_count, 3)


class LinkTests(ProjectTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.outside = self.base / "outside"
        self.outside.mkdir()
        (self.outside / "private.py").write_text("OUTSIDE = 'do-not-read'\n", encoding="utf-8")
        self.write("main.py")

    def link(self, name: str, target: Path, is_dir: bool) -> None:
        try:
            os.symlink(target, self.root / name, target_is_directory=is_dir)
        except (OSError, NotImplementedError) as error:
            self.skipTest(f"symbolic links are not permitted here: {error}")

    def test_external_symlinks_are_not_followed(self) -> None:
        self.link("linked_dir", self.outside, True)
        self.link("linked.py", self.outside / "private.py", False)
        self.assertEqual(self.scanned(), ["main.py"])
        self.assertNotIn("do-not-read", self.generate())

    def test_symlink_cycle_terminates(self) -> None:
        self.link("loop", self.root, True)
        self.assertEqual(self.scanned(), ["main.py"])

    def test_force_refuses_to_write_through_a_symlink(self) -> None:
        victim = self.outside / "private.py"
        before = victim.read_text(encoding="utf-8")
        self.link(contextsync.DEFAULT_OUTPUT, victim, False)
        code, _, stderr = self.run_cli("--force")
        self.assertEqual(code, 1)
        self.assertIn("symbolic link", stderr)
        self.assertEqual(victim.read_text(encoding="utf-8"), before)

    def test_links_are_not_followed_simulated(self) -> None:
        """Covers the link handling where creating real links is not permitted."""
        self.write("linked.py", "LINK = 'do-not-read'\n")
        self.write("linked_dir/private.py", "LINK = 'do-not-read'\n")
        real_is_link = contextsync._is_link

        def fake_is_link(entry) -> bool:
            return entry.name.startswith("linked") or real_is_link(entry)

        with mock.patch.object(contextsync, "_is_link", fake_is_link):
            result = contextsync.scan_project(self.root)
            self.assertNotIn("do-not-read", self.generate())
        self.assertEqual([file.path for file in result.files], ["main.py"])
        self.assertEqual(result.excluded["symbolic link"], 2)

    def test_force_refuses_symlinked_output_simulated(self) -> None:
        target = self.write(contextsync.DEFAULT_OUTPUT, "victim")
        with mock.patch.object(Path, "is_symlink", lambda path: path.name == target.name):
            code, _, stderr = self.run_cli("--force")
        self.assertEqual(code, 1)
        self.assertIn("symbolic link", stderr)
        self.assertEqual(target.read_text(encoding="utf-8"), "victim")

    @unittest.skipUnless(os.name == "nt", "junctions exist only on Windows")
    def test_external_junctions_are_not_followed(self) -> None:
        # Unlike symbolic links, junctions need no special privilege.
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(self.root / "junction"), str(self.outside)],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        self.assertEqual(self.scanned(), ["main.py"])


class GitignoreTests(ProjectTestCase):
    def assert_rules(self, patterns: str, cases: dict[str, bool]) -> None:
        rules = contextsync.parse_gitignore(patterns, "")
        for path, expected in cases.items():
            with self.subTest(patterns=patterns, path=path):
                is_dir = path.endswith("/")
                actual = contextsync.is_ignored(rules, path.rstrip("/"), is_dir)
                self.assertEqual(actual, expected)

    def test_pattern_semantics(self) -> None:
        self.assert_rules("*.txt", {"a.txt": True, "x/a.txt": True, "a.txt.py": False})
        self.assert_rules("/top.py", {"top.py": True, "x/top.py": False})
        self.assert_rules(
            "docs/*.md", {"docs/a.md": True, "docs/x/a.md": False, "x/docs/a.md": False}
        )
        self.assert_rules("out/", {"out/": True, "x/out/": True, "out": False})
        self.assert_rules("**/tmp", {"tmp": True, "a/b/tmp": True, "atmp": False})
        self.assert_rules("a/**/z", {"a/z": True, "a/b/c/z": True, "b/a/z": False})
        self.assert_rules("logs/**", {"logs/a": True, "logs/a/b": True, "logs/": False})
        self.assert_rules("f?o[0-9].py", {"foo1.py": True, "fooo1.py": False, "foox.py": False})
        self.assert_rules("[!a]bc", {"xbc": True, "abc": False})
        self.assert_rules("*.log\n!keep.log", {"x.log": True, "keep.log": False})
        self.assert_rules("# comment\n\n\\#file\n\\!bang", {"#file": True, "!bang": True, "x": False})
        self.assert_rules("trail.py   ", {"trail.py": True})
        self.assert_rules("[z-a]\nok.py", {"ok.py": True, "z": False})
        self.assert_rules("a*b*c", {"aXbXbc": True, "abc": True, "acb": False, "a/bc": False})
        self.assert_rules("a/**/b/**/c", {"a/b/c": True, "a/x/b/y/z/c": True, "a/x/c": False})
        self.assert_rules("**/x/*.py", {"x/a.py": True, "q/x/a.py": True, "q/x/y/a.py": False})
        self.assert_rules("**", {"a": True, "a/b": True})
        self.assert_rules("a**b", {"axxb": True, "a/b": False})

    def test_nested_gitignore_applies_only_below_its_folder(self) -> None:
        self.write(".gitignore", "*.gen.py\nprivate/\n")
        self.write("sub/.gitignore", "local.py\n!wanted.gen.py\n")
        for path in (
            "a.gen.py", "local.py", "private/p.py", "sub/local.py", "sub/x.gen.py",
            "sub/wanted.gen.py", "sub/deep/local.py",
        ):
            self.write(path)
        self.assertEqual(
            self.scanned(), [".gitignore", "local.py", "sub/.gitignore", "sub/wanted.gen.py"]
        )

    def test_hostile_patterns_are_fast(self) -> None:
        started = time.perf_counter()
        for pattern, path in (("*a" * 30 + "b", "a" * 250), ("**/a/" * 20 + "b", "a/" * 100 + "c")):
            rules = contextsync.parse_gitignore(pattern, "")
            self.assertFalse(contextsync.is_ignored(rules, path, False))
        self.assertLess(time.perf_counter() - started, 5)

    def test_folder_with_unreadable_rules_is_skipped_not_exposed(self) -> None:
        self.write("main.py")
        self.write("sub/.gitignore", b"private.py\x00")
        self.write("sub/private.py", "PRIVATE = 'do-not-read'\n")
        result = contextsync.scan_project(self.root)
        self.assertEqual([file.path for file in result.files], ["main.py"])
        self.assertEqual(result.skipped_dirs["unreadable"], 1)
        # At the root there is nothing safe to scan, so the run fails cleanly.
        self.write(".gitignore", b"private.py\x00")
        code, _, stderr = self.run_cli()
        self.assertEqual(code, 1)
        self.assertIn("unreadable .gitignore", stderr)

    def test_inaccessible_gitignore_does_not_crash(self) -> None:
        self.write("main.py")
        self.write(".gitignore", "x\n")
        with mock.patch.object(Path, "is_file", side_effect=PermissionError(13, "denied")):
            self.assertIn("main.py", self.scanned())

    def test_parent_repository_rules_apply_to_a_subfolder(self) -> None:
        (self.base / ".git").mkdir()
        (self.base / ".gitignore").write_text("internal.py\n/demo/anchored.py\n", encoding="utf-8")
        for path in ("internal.py", "anchored.py", "public.py"):
            self.write(path)
        self.assertEqual(self.scanned(), ["public.py"])


class RedactionTests(ProjectTestCase):
    def assert_redacted(self, text: str, secret: str, language: str = "") -> None:
        with self.subTest(text=text, language=language):
            result, count = contextsync.redact_secrets(text, language)
            self.assertNotIn(secret, result)
            self.assertIn(contextsync.REDACTED, result)
            self.assertGreaterEqual(count, 1)
            self.assertEqual(contextsync.redact_secrets(result, language), (result, 0))
            # A preceding string literal must not confuse the match.
            result, _ = contextsync.redact_secrets(f'x = "a";\n{text}', language)
            self.assertNotIn(secret, result)

    def test_known_token_formats(self) -> None:
        for secret in (AWS_KEY, GITHUB_TOKEN, OPENAI_KEY, STRIPE_KEY, SLACK_TOKEN, JWT):
            self.assert_redacted(f"value = load({secret!r})", secret)

    def test_more_vendor_tokens(self) -> None:
        letters, digits = "a1B2c3D4e5F6g7H8i9J0k1L2", "0123456789abcdef"
        for secret in (
            "dckr_" + "pat_" + letters, "hvs" + "." + letters, "gsk" + "_" + letters,
            "dapi" + digits * 2, "ATATT" + "3" + letters, "xapp" + "-1-" + letters,
            "AGE-SECRET-" + "KEY-1" + letters.upper(), "lin_" + "api_" + letters,
            "key" + "-" + digits * 2, "sbp" + "_" + digits * 2 + digits[:8],
            "nvapi" + "-" + letters, "LS0tLS1C" + "RUdJTiBSU0EgUFJJVkFURSBLRVk",
        ):
            self.assert_redacted(f"use({secret!r})", secret)

    def test_private_keys(self) -> None:
        body = "MIIEpAIBAAKCAQEA" * 4
        self.assert_redacted(f"before\n{PRIVATE_KEY}\nafter", body)
        self.assert_redacted(PRIVATE_KEY.replace("\n", "\\n"), body)
        self.assert_redacted(PRIVATE_KEY.rsplit("\n", 1)[0], body)
        text, _ = contextsync.redact_secrets(f"before\n{PRIVATE_KEY}\nafter")
        self.assertEqual(text, f"before\n{contextsync.REDACTED}\nafter")

    def test_quoted_assignments(self) -> None:
        for text in (
            'password = "hunter2"',
            "DB_PASSWORD='hunter2'",
            '"password": "hunter2",',
            'password: str = "hunter2"',
            "const dbPassword: string = `hunter2`;",
            'config["password"] = "hunter2"',
            'if password == "hunter2":',
            "'secret' => 'hunter2',",
            'os.environ.get("DB_PASSWORD", "hunter2")',
            "define('DB_PASSWORD', 'hunter2');",
            'process.env.API_KEY || "hunter2"',
            '{"name": "DB_PASSWORD", "value": "hunter2"}',
            "<password>hunter2</password>",
            'conn = "Server=db;User Id=sa;Password=hunter2;"',
            "docker run -e DB_PASSWORD=hunter2 app",
            "https://api.example.com/v1?api_key=hunter2",
            "mytool --password hunter2",
            "curl -u admin:hunter2 https://example.com",
            'DataSource.create().password("hunter2")',
        ):
            self.assert_redacted(text, "hunter2")
        self.assert_redacted('token = "a8f5f167f44f4964"', "a8f5f167f44f4964")
        self.assert_redacted("Authorization: Bearer a8f5f167f44f4964e6c998de", "a8f5f167")

    def test_leaks_found_in_the_release_audit(self) -> None:
        for text, language in (
            ("DB_PASS = 'hunter2'", "python"),
            ("auth: { user: 'me', pass: 'hunter2' }", "javascript"),
            ("dbPass: 'hunter2'", "javascript"),
            ('#define WIFI_PASSWORD "hunter2"', "cpp"),
            ('char password[] = "hunter2";', "c"),
            ("CREATE USER app WITH PASSWORD 'hunter2';", "sql"),
            ("CREATE USER app IDENTIFIED BY 'hunter2';", "sql"),
            ("requests.get(url, auth=('admin', 'hunter2'))", "python"),
            ('props.setProperty("db.password", "hunter2");', "java"),
            ('props.put("password", "hunter2");', "java"),
            ('ENV.fetch("DB_PASSWORD", "hunter2")', "ruby"),
            ('variable "db_password" {\n  default = "hunter2"\n}', "hcl"),
            ('<string name="api_key">hunter2</string>', "xml"),
            ('<property name="password">hunter2</property>', "xml"),
            ("# password: hunter2", "python"),
            ("// password: hunter2", "javascript"),
            ('password = (\n    "hunter2"\n)', "python"),
            ('const password =\n  "hunter2";', "javascript"),
            ('SECRET = """\nhunter2\n"""', "python"),
            ('passwords = ["hunter2", "x"]', "python"),
            ('args: ["--password", "hunter2"]', "yaml"),
            ("{user: a, password: hunter2}", "yaml"),
            ("password=#hunter2", "properties"),
            ('password: "hunter2', "yaml"),
            ("set password=hunter2", "batch"),
            ("mysql -u root -phunter2 db", "bash"),
            ("sshpass -p hunter2 ssh host", "bash"),
            ("docker run -e DB_PASSWORD=hunter2,x app", "markdown"),
            ("run --db-password=hunter2", "bash"),
            ("password_db = 'hunter2'", "python"),
            ('let password = r#"hunter2"#;', "rust"),
            ('<Api apiKey={"hunter2"} />', "tsx"),
            ('curl -H "X-Api-Key: hunter2abc" https://example.com', "bash"),
            ("password = '" + "hunter2" * 700 + "'", "python"),
            ("https://x.example.net/c?sv=1&sig=hunter2abcdefghijklmnop%3D", "markdown"),
            ("APP_KEY=base64:hunter2abcdefg", "markdown"),
            ("jwt_key = 'hunter2abcdef'", "python"),
            ("secret_key_base: 'hunter2abc'", "ruby"),
            ("SECRET_KEY = config('SECRET_KEY', default='hunter2')", "python"),
            ("SECRET_KEY: str = Field('hunter2')", "python"),
            ("password := []byte(\"hunter2\")", "go"),
            ("add_argument('--password', default='hunter2')", "python"),
            ('@Value("${db.password:hunter2}")', "java"),
            ('let pwd: &str = "hunter2";', "rust"),
            ('val apiKey by lazy { "hunter2" }', "kotlin"),
            ('"Server=x; User Id=sa; Password = hunter2; Port=1"', "json"),
            ('DriverManager.getConnection(url, "sa", "hunter2")', "java"),
            ('WiFi.begin("network", "hunter2");', "cpp"),
            ("jwt.sign(payload, 'hunter2')", "javascript"),
            ("setx API_KEY hunter2", "batch"),
            ("aws configure set aws_secret_access_key hunter2", "bash"),
            ("requirepass hunter2", "ini"),
            ("command: redis-server --requirepass hunter2", "yaml"),
            ("smtp.login('me@example.com', 'hunter2')", "python"),
            ("new PDO($dsn, 'root', 'hunter2')", "php"),
            ("The admin password is `hunter2`.", "markdown"),
            ("password:\n  hunter2", "yaml"),
            ('<Password Value="hunter2" />', "xml"),
            ("<password><![CDATA[hunter2]]></password>", "xml"),
            ("CREATE LOGIN x WITH PASSWORD = N'hunter2'", "sql"),
            ("Log in as admin, password: hunter2", "markdown"),
            ("**Password:** hunter2", "markdown"),
            ("| password | hunter2 |", "markdown"),
        ):
            self.assert_redacted(text, "hunter2", language)

    def test_kubernetes_secret_values(self) -> None:
        text = (
            "kind: Secret\ndata:\n  username: hunter2\n  other: |\n    hunter2\n"
            "---\nkind: ConfigMap\ndata:\n  color: blue\n"
        )
        self.assert_redacted(text, "hunter2", "yaml")
        self.assertIn("color: blue", contextsync.redact_secrets(text, "yaml")[0])

    def test_unquoted_configuration_values(self) -> None:
        self.assert_redacted("db:\n  password: hunter2  # prod", "hunter2", "yaml")
        self.assert_redacted("db.password=hunter2", "hunter2", "properties")
        self.assert_redacted("ENV API_KEY=hunter2", "hunter2", "dockerfile")
        self.assert_redacted("ENV API_KEY hunter2", "hunter2", "dockerfile")
        self.assert_redacted("a:\n  secret: |\n    one\n    hunter2\n  b: 1", "hunter2", "yaml")
        self.assert_redacted("password: ${DB_PASSWORD:-hunter2}", "hunter2", "yaml")
        self.assert_redacted("- name: DB_PASSWORD\n  value: hunter2", "hunter2", "yaml")
        self.assert_redacted('{\n  "password": 482910\n}', "482910", "json")

    def test_connection_strings(self) -> None:
        for text in (
            "postgres://admin:hunter2@db.internal:5432/app",
            "mongodb+srv://admin:hunter2@cluster.example.net",
            "redis://:hunter2@cache:6379/0",
            "https://user:hunter2@example.com/repo.git",
            "mysql://root:p/hunter2@db/app",
            "mysql://root:p@hunter2@db/app",
        ):
            self.assert_redacted(f'DATABASE_URL = "{text}"', "hunter2")
        text, _ = contextsync.redact_secrets("postgres://admin:hunter2@db:5432/app")
        self.assertEqual(text, f"postgres://admin:{contextsync.REDACTED}@db:5432/app")

    def test_ordinary_code_is_left_alone(self) -> None:
        for text, language in (
            ("password = get_password()", "python"),
            ("def login(username: str, password: str) -> Token:", "python"),
            ("api_key = os.environ['API_KEY']", "python"),
            ("token = tokens[index + 1]", "python"),
            ("max_tokens = 4096", "python"),
            ('def check(password):\n    """Return True if valid."""', "python"),
            ('<a href="/" accesskey="I">index</a>', "html"),
            ('api_key = "sk-..."', "python"),
            ('"api_key": [],', "json"),
            ("tokenizer = 'bert-base-uncased'", "python"),
            ("fields = ['username', 'password', 'email']", "python"),
            ('<input type={show ? "text" : "password"} name="password" />', "tsx"),
            ('<input type={show ? "password" : "text"} />', "tsx"),
            ('"password": "Enter your password"', "json"),
            ("token_url = 'https://auth.example.com/oauth2/token'", "python"),
            ("fetch(url, { credentials: 'include' })", "javascript"),
            ("password: ${DB_PASSWORD}", "yaml"),
            ("token: ${{ secrets.GITHUB_TOKEN }}", "yaml"),
            ("id-token: write", "yaml"),
            ('"secrets": {', "json"),
            ("PASSWORD=$DB_PASSWORD", "bash"),
            ("Password: must be long enough", "markdown"),
            ("http://localhost:3000/@vite/client", "javascript"),
            ('"jsonwebtoken": "^9.0.2",', "json"),
            ('"js-tokens": "^4.0.0",', "json"),
            (".sk-folding-cube-animation-child { }", "css"),
            ("SECRET_KEY = os.environ.get('DJANGO_SECRET_2')", "python"),
            ("password = getpass('Enter it: ')", "python"),
            ("password = read_file('db.txt')", "python"),
            ("api_key = Field(default=None)", "python"),
            ('TOKEN_RE = re.compile(r"[a-z0-9]{8,}")', "python"),
            ("a = 1; password = compute(b); c == d", "javascript"),
            ("echo ${DB_PASSWORD:?must-be-set}", "bash"),
            ("for x in y:\n    pass\n\nNAME = 'abc123'", "python"),
            ('errors.add("password", "must be longer than 8")', "ruby"),
            ("'password' => ['required', 'string'],", "php"),
            ("client = Client(url, API_KEY=load_key(1))", "python"),
            ('"password": {"type": "string"}', "json"),
            ("Set the password: at least 12 characters", "markdown"),
            ("django-rest-passwordreset==1.3.0", "text"),
            ("authorization: string;", "typescript"),
            ('<string name="password">Password</string>', "xml"),
        ):
            with self.subTest(text=text):
                self.assertEqual(contextsync.redact_secrets(text, language), (text, 0))

    def test_pathological_input_is_fast(self) -> None:
        # Each input is timed alone: a regex that backtracks badly needs far
        # longer than the limit, while a slow or busy machine stays below it.
        size = 24_000
        for unit in (
            "a", "password", "+", "a.", "a://", " ", '"', "a://:", "password:", "name:", "=",
            "password='", "password=[", "# ", "{", "|password", "x-key", "curl ", "mysql ",
            "data:\n", "password: |\n ", "-----BEGIN " + "PRIVATE KEY-----", "password default ",
        ):
            text = unit * (size // len(unit))
            for language in ("yaml", "markdown"):
                with self.subTest(unit=unit, language=language):
                    started = time.perf_counter()
                    contextsync.redact_secrets(text, language)
                    self.assertLess(time.perf_counter() - started, 5)

    def test_secrets_are_redacted_before_descriptions_are_shortened(self) -> None:
        url = "postgres://admin:canary" + "w" * 40 + "@db/x"
        self.write("README.md", "# Demo\n\n" + "word " * 74 + url + " and more text.\n")
        self.assertNotIn("canary", self.generate())
        self.write("package.json", '{"description": "' + "word " * 56 + url + '"}')
        self.assertNotIn("canary", self.generate("--agents"))
        self.assertNotIn("canary", (self.root / "AGENTS.md").read_text(encoding="utf-8"))

    def test_unquoted_password_in_the_description(self) -> None:
        self.write(
            "README.md",
            "# Demo\n\nThe public demo account for this service.\npassword: canary-7\n",
        )
        for arguments in ((), ("--tree-only",)):
            self.assertNotIn("canary", self.generate(*arguments))

    def test_secrets_in_file_names(self) -> None:
        self.write(f"src/{GITHUB_TOKEN}.py", "x = 1\n")
        self.assertNotIn(GITHUB_TOKEN, self.generate())
        self.assertNotIn(GITHUB_TOKEN, self.generate("--max-kb", "1", "--agents"))

    def test_secrets_never_reach_generated_files(self) -> None:
        self.write(".env", "TOP=env-file-canary\n")
        self.write(".env.local", "TOP=env-local-canary\n")
        self.write("server.key", "key-file-canary\n")
        self.write("app.py", f'KEY = "{OPENAI_KEY}"\npassword = "code-canary-1"\n')
        self.write("settings.yaml", "db:\n  password: yaml-canary-2\n")
        self.write("README.md", f"# Demo\n\nThis demo talks to the API with key {GITHUB_TOKEN} daily.\n")
        self.write(
            "package.json",
            '{"name": "demo", "dependencies": {"x": "git+https://me:dep-canary@example.com/x.git"}}',
        )
        self.generate("--agents", "--claude")
        for name in (contextsync.DEFAULT_OUTPUT, "AGENTS.md", "CLAUDE.md"):
            text = (self.root / name).read_text(encoding="utf-8")
            self.assertNotIn("canary", text)
            self.assertNotIn(OPENAI_KEY, text)
            self.assertNotIn(GITHUB_TOKEN, text)
            self.assertNotIn(str(self.base), text)


class TechnologyTests(ProjectTestCase):
    MANIFESTS = {
        "requirements.txt": (
            "# comment\n-r other.txt\nfastapi[all]>=0.100,<1  # web\nuvicorn\n",
            ("fastapi", ">=0.100,<1"), "FastAPI", "pip",
        ),
        "pyproject.toml": (
            '[project]\nname = "x"\nrequires-python = ">=3.9"\n'
            'dependencies = [\n  "django>=4.2", # web\n  "celery",\n]\n',
            ("django", ">=4.2"), "Django", "pip",
        ),
        "Pipfile": ('[packages]\nflask = "==3.0"\n', ("flask", "==3.0"), "Flask", "Pipenv"),
        "package.json": ('{"dependencies": {"react": "^18.2.0"}}', ("react", "^18.2.0"), "React", "npm"),
        "Cargo.toml": (
            '[package]\nname = "x"\n[dependencies]\naxum = { version = "0.7", features = ["ws"] }\n',
            ("axum", "0.7"), "Axum", "Cargo",
        ),
        "go.mod": (
            "module example.com/x\n\ngo 1.22\n\nrequire (\n\tgithub.com/labstack/echo/v4 v4.11.0\n"
            "\tgolang.org/x/sys v0.1.0 // indirect\n)\n",
            ("github.com/labstack/echo/v4", "v4.11.0"), "Echo", "Go modules",
        ),
        "pom.xml": (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<project xmlns="http://maven.apache.org/POM/4.0.0"><artifactId>x</artifactId>'
            "<dependencies><dependency><groupId>org.springframework.boot</groupId>"
            "<artifactId>spring-boot-starter-web</artifactId><version>3.2.0</version>"
            "</dependency></dependencies></project>",
            ("org.springframework.boot:spring-boot-starter-web", "3.2.0"), "Spring Boot", "Maven",
        ),
        "build.gradle": (
            "dependencies {\n    implementation 'io.ktor:ktor-server-core:2.3.0'\n}\n",
            ("io.ktor:ktor-server-core", "2.3.0"), "Ktor", "Gradle",
        ),
        "build.gradle.kts": (
            'dependencies {\n    implementation("io.quarkus:quarkus-rest:3.0.0")\n}\n',
            ("io.quarkus:quarkus-rest", "3.0.0"), "Quarkus", "Gradle",
        ),
        "Gemfile": ('gem "rails", "~> 7.1"\n', ("rails", "~> 7.1"), "Ruby on Rails", "Bundler"),
        "composer.json": (
            '{"require": {"php": "^8.2", "laravel/framework": "^11.0"}}',
            ("laravel/framework", "^11.0"), "Laravel", "Composer",
        ),
        "Shop.csproj": (
            '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup>'
            "<TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup>"
            '<PackageReference Include="Serilog" Version="3.1.1" /></ItemGroup></Project>',
            ("Serilog", "3.1.1"), "ASP.NET Core", "NuGet",
        ),
    }

    def test_every_supported_manifest(self) -> None:
        # "fallback" exercises the parser used when tomllib is missing (Python < 3.11).
        for toml in (contextsync.tomllib, None):
            for name, (content, dependency, framework, manager) in self.MANIFESTS.items():
                with self.subTest(manifest=name, fallback=toml is None):
                    path = self.write(name, content)
                    with mock.patch.object(contextsync, "tomllib", toml):
                        info = self.analyze()
                    path.unlink()
                    self.assertEqual(info.unparsed_manifests, [])
                    self.assertIn(dependency, info.manifests[0].dependencies)
                    self.assertIn(framework, info.frameworks)
                    self.assertIn(manager, info.package_managers)

    def test_toml_fallback_edge_cases(self) -> None:
        parse = contextsync.parse_toml_subset
        self.assertEqual(
            parse('a = "this is true, b = 2"\nc = {version = "1, d = 2", dev = true}'),
            {"a": "this is true, b = 2", "c": {"version": "1, d = 2", "dev": True}},
        )
        self.assertEqual(parse("a = {[]: 1}\nb = 1979-05-27\n[t]\nc = 3"), {"t": {"c": 3}})
        started = time.perf_counter()
        parse("a = [\n" + '  "xxxxxxxxxxxxxxxxxxxx",\n' * 30_000)
        parse("a = [\n" + '  "x]",]\n' * 30_000)
        self.assertLess(time.perf_counter() - started, 10)

    def test_indirect_go_modules_are_left_out(self) -> None:
        self.write("go.mod", self.MANIFESTS["go.mod"][0])
        self.assertEqual(len(self.analyze().manifests[0].dependencies), 1)

    def test_metadata_languages_and_type(self) -> None:
        self.write(
            "pyproject.toml",
            '[project]\nname = "shiny"\ndescription = "A shiny tool."\n'
            '[project.scripts]\nshiny = "shiny:main"\n',
        )
        for path in ("a.py", "b.py", "c.ts", "index.html", "x.css", "y.css", "z.css"):
            self.write(path)
        info = self.analyze()
        self.assertEqual(info.name, "shiny")
        self.assertEqual(info.description, "A shiny tool.")
        self.assertEqual(info.project_type, "Command-line tool")
        self.assertEqual(info.main_languages, ["Python", "TypeScript"])

    def test_lock_file_reveals_package_manager(self) -> None:
        self.write("package.json", "{}")
        self.write("pnpm-lock.yaml")
        self.assertEqual(self.analyze().package_managers, ["pnpm"])

    def test_malformed_manifests_are_reported_not_fatal(self) -> None:
        self.write("package.json", "{ nope")
        self.write("composer.json", '["unexpected", "shape"]')
        self.write("pom.xml", '<!DOCTYPE x [<!ENTITY a "b">]><project>&a;</project>')
        info = self.analyze()
        self.assertEqual(sorted(info.unparsed_manifests), ["package.json", "pom.xml"])
        self.assertIn("Could not be parsed", self.generate())

    def test_description_comes_from_the_first_readme_paragraph(self) -> None:
        self.write(
            "README.md",
            "# Demo\n\n**A catchy tagline that is long enough to be picked.**\n\n"
            "[![Badge](https://x/y.svg)](https://x)\n\n**Demo** is a [small](https://x) tool\n"
            "that prints greetings.\n\nMore text.\n",
        )
        self.assertEqual(
            self.analyze().description, "Demo is a small tool that prints greetings."
        )

    def test_unknown_project_gets_no_invented_description(self) -> None:
        self.write("notes.txt", "hello\n")
        text = self.generate()
        self.assertNotIn("**Description:**", text)
        self.assertIn("**Detected type:** Unknown", text)


class RenderingTests(ProjectTestCase):
    def test_tree_layout(self) -> None:
        for path in ("src/main.py", "src/utils/helpers.py", "README.md", "pyproject.toml"):
            self.write(path)
        files = contextsync.scan_project(self.root).files
        self.assertEqual(
            contextsync.render_tree("demo", files),
            "demo/\n"
            "├── src/\n"
            "│   ├── utils/\n"
            "│   │   └── helpers.py\n"
            "│   └── main.py\n"
            "├── pyproject.toml\n"
            "└── README.md",
        )

    def test_tree_limits(self) -> None:
        files = [contextsync.ProjectFile(f"d/f{index:04}.py", 1) for index in range(200)]
        files.append(contextsync.ProjectFile("1/2/3/4/5/6/7/8.py", 1))
        tree = contextsync.render_tree("demo", files)
        self.assertIn("... (140 more)", tree)
        self.assertIn("6/ ... (1 file)", tree)
        self.assertNotIn("7/", tree)

    def test_all_sections_are_present_in_order(self) -> None:
        self.write("main.py", "print('hi')\n")
        text = self.generate()
        positions = [
            text.index(f"\n## {title}\n")
            for title in (
                "Project Overview", "Detected Technologies", "Dependencies", "Project Structure",
                "Important Files", "Source Code Context", "Context Statistics",
                "Security and Exclusion Notes",
            )
        ]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("### `main.py`\n\n```python\nprint('hi')\n```", text)
        self.assertIn("- `main.py`: Conventional entry-point name", text)

    def test_statistics_match_the_document(self) -> None:
        self.write("main.py", "print('hi')\n")
        self.write("LICENSE", "MIT\n")
        self.write("logo.png")
        text = self.generate()
        size = len(text.encode("utf-8"))
        for row in (
            "| Files scanned | 3 |",
            "| Files included with contents | 1 |",
            "| Files listed without contents | 1 |",
            "| Files excluded | 1 |",
            "| Source characters included | 12 |",
            f"| Approximate tokens in this document | ~{-(-len(text) // 4):,} |",
            f"| Size of this document | {size / 1024:.1f} KB |",
        ):
            self.assertIn(row, text)

    def test_code_fence_is_longer_than_fences_in_the_file(self) -> None:
        self.write("README.md", "````md\n```\nx\n```\n````\n")
        self.assertIn("`````markdown\n````md", self.generate())

    def test_invalid_and_utf16_encodings(self) -> None:
        self.write("latin.py", b"# caf\xe9\n")
        self.write("requirements.txt", "flask==3.0\n".encode("utf-16"))
        text = self.generate()
        self.assertIn("# caf\ufffd", text)
        self.assertIn("`flask ==3.0`", text)

    def test_size_budget_keeps_the_most_important_files(self) -> None:
        self.write("main.py", "a" * 60)
        self.write("other.py", "b" * 60)
        with mock.patch.object(contextsync, "MAX_TOTAL_SOURCE_BYTES", 100):
            text = self.generate()
        self.assertIn("a" * 60, text)
        self.assertNotIn("b" * 60, text)
        self.assertIn("**Omitted because of size limits:** `other.py`", text)


class CliTests(ProjectTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.write("main.py", "SMALL = 'small-marker'\n")

    @property
    def output(self) -> Path:
        return self.root / contextsync.DEFAULT_OUTPUT

    def test_generates_output_and_reports_success(self) -> None:
        code, stdout, _ = self.run_cli()
        self.assertEqual(code, 0)
        self.assertIn("Files included: 1", stdout)
        self.assertIn("PROJECT_CONTEXT.md generated successfully", stdout)
        self.assertIn("small-marker", self.output.read_text(encoding="utf-8"))

    def test_runs_as_a_script_in_the_current_directory(self) -> None:
        script = Path(contextsync.__file__).resolve()
        done = subprocess.run(
            [sys.executable, str(script)], cwd=self.root, capture_output=True, check=False
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue(self.output.is_file())

    def test_tree_only_contains_no_source(self) -> None:
        code, _, _ = self.run_cli("--tree-only")
        text = self.output.read_text(encoding="utf-8")
        self.assertEqual(code, 0)
        self.assertIn("main.py", text)
        self.assertIn("## Context Statistics", text)
        self.assertNotIn("small-marker", text)
        self.assertNotIn("## Source Code Context", text)

    def test_max_kb_limits_individual_files(self) -> None:
        self.write("large.py", "# large-marker\n" + "x = 1\n" * 500)
        self.assertNotIn("large-marker", self.generate("--max-kb", "1"))
        self.assertIn("large-marker", self.generate("--max-kb", "10"))

    def test_invalid_arguments_exit_with_2(self) -> None:
        for value in ("0", "-5", "abc", "1.5"):
            with self.subTest(value=value):
                code, _, stderr = self.run_cli("--max-kb", value)
                self.assertEqual(code, 2)
                self.assertIn("positive whole number", stderr)
        self.assertFalse(self.output.exists())

    def test_invalid_directories_exit_with_2(self) -> None:
        for target, message in (
            (self.root / "missing", "does not exist"),
            (self.root / "main.py", "not a directory"),
        ):
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as raised:
                contextsync.main([str(target)])
            self.assertEqual(raised.exception.code, 2)
            self.assertIn(message, stderr.getvalue())

    def test_existing_output_is_protected_unless_forced(self) -> None:
        self.output.write_text("mine", encoding="utf-8")
        code, _, stderr = self.run_cli()
        self.assertEqual(code, 1)
        self.assertIn("--force", stderr)
        self.assertEqual(self.output.read_text(encoding="utf-8"), "mine")
        self.assertEqual(self.run_cli("--force")[0], 0)
        self.assertIn("small-marker", self.output.read_text(encoding="utf-8"))

    def test_custom_output_path(self) -> None:
        custom = self.base / "custom.md"
        self.assertEqual(self.run_cli("--output", str(custom))[0], 0)
        self.assertTrue(custom.is_file())
        self.assertFalse(self.output.exists())
        code, _, stderr = self.run_cli("--output", str(self.base / "nowhere" / "x.md"))
        self.assertEqual(code, 1)
        self.assertIn("output directory does not exist", stderr)

    def test_generated_files_are_excluded_from_later_scans(self) -> None:
        first = self.generate()
        self.assertEqual(self.generate(), first)
        # A file written under another name is recognised by its marker.
        self.run_cli("--output", str(self.root / "older-context.md"))
        self.assertEqual(self.scanned(), ["main.py"])
        self.assertEqual(self.generate().count("small-marker"), 1)

    def test_output_with_a_source_extension_never_includes_itself(self) -> None:
        custom = self.root / "context.py"
        for _ in range(3):
            self.assertEqual(self.run_cli("--output", str(custom), "--force")[0], 0)
        self.assertEqual(custom.read_text(encoding="utf-8").count("small-marker"), 1)
        # Another run sees that file, recognises it and does not embed it either.
        self.assertEqual(self.generate().count("small-marker"), 1)

    def test_filesystem_errors_have_no_traceback(self) -> None:
        with mock.patch.object(contextsync, "run", side_effect=PermissionError(13, "denied", "x")):
            code, _, stderr = self.run_cli()
        self.assertEqual(code, 1)
        self.assertIn("denied", stderr)

    def test_every_clipboard_failure_keeps_the_files(self) -> None:
        expected = self.generate()
        for error in (
            FileNotFoundError(), PermissionError(), subprocess.TimeoutExpired("clip", 10),
            subprocess.CalledProcessError(1, "clip"),
        ):
            with self.subTest(error=error):
                self.clipboard_run.side_effect = error
                with mock.patch.object(contextsync, "clipboard_commands", return_value=[["clip"]]):
                    code, _, stderr = self.run_cli("--copy", "--force", "--agents")
                self.assertEqual(code, 0)
                self.assertIn("Clipboard unavailable", stderr)
                self.assertEqual(self.output.read_text(encoding="utf-8"), expected)
                self.assertTrue((self.root / "AGENTS.md").is_file())

    def test_clipboard_input_per_platform(self) -> None:
        self.clipboard_run.side_effect = None
        for platform, encoding in (("win32", "utf-16-le"), ("darwin", "utf-8"), ("linux", "utf-8")):
            with self.subTest(platform=platform), mock.patch.object(sys, "platform", platform):
                with mock.patch.object(contextsync, "clipboard_commands", return_value=[["x"]]):
                    self.assertTrue(contextsync.copy_to_clipboard("café ✓"))
                options = self.clipboard_run.call_args.kwargs
                self.assertEqual(options["input"].decode(encoding), "café ✓")
                self.assertEqual(options["stdout"], subprocess.DEVNULL)
                if platform == "darwin":
                    self.assertEqual(options["env"]["LC_ALL"], "en_US.UTF-8")

    def test_clipboard_failure_keeps_the_file(self) -> None:
        with mock.patch.object(contextsync, "clipboard_commands", return_value=[]):
            code, _, stderr = self.run_cli("--copy")
        self.assertEqual(code, 0)
        self.assertIn("Clipboard unavailable", stderr)
        self.assertTrue(self.output.is_file())

    def test_copy_passes_the_whole_document(self) -> None:
        with mock.patch.object(contextsync, "copy_to_clipboard", return_value=True) as copy:
            code, stdout, _ = self.run_cli("--copy")
        self.assertEqual(code, 0)
        self.assertIn("Copied to clipboard", stdout)
        copy.assert_called_once_with(self.output.read_text(encoding="utf-8"))

    def test_clipboard_tries_the_next_command(self) -> None:
        commands = [["first"], ["second"]]
        with mock.patch.object(contextsync, "clipboard_commands", return_value=commands):
            self.clipboard_run.side_effect = [OSError(), None]
            self.assertTrue(contextsync.copy_to_clipboard("héllo"))
            tried = [call.args[0] for call in self.clipboard_run.call_args_list]
            self.assertEqual(tried, commands)
            self.clipboard_run.side_effect = OSError()
            self.assertFalse(contextsync.copy_to_clipboard("héllo"))

    def test_clipboard_command_selection(self) -> None:
        with mock.patch("shutil.which", side_effect=lambda name: name == "xclip"):
            with mock.patch.object(sys, "platform", "linux"):
                self.assertEqual(
                    contextsync.clipboard_commands(), [["xclip", "-selection", "clipboard"]]
                )
            with mock.patch.object(sys, "platform", "darwin"):
                self.assertEqual(contextsync.clipboard_commands(), [])
        with mock.patch("shutil.which", return_value="found"):
            with mock.patch.object(sys, "platform", "linux"):
                self.assertEqual(
                    [command[0] for command in contextsync.clipboard_commands()],
                    ["wl-copy", "xclip"],
                )
            with mock.patch.object(sys, "platform", "darwin"):
                self.assertEqual(contextsync.clipboard_commands(), [["pbcopy"]])

    @unittest.skipUnless(sys.platform == "win32", "Windows only")
    def test_windows_clipboard_command_is_absolute(self) -> None:
        self.assertTrue(all(os.path.isabs(cmd[0]) for cmd in contextsync.clipboard_commands()))


class InstructionFileTests(ProjectTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.write("pyproject.toml", '[project]\nname = "demo"\nrequires-python = ">=3.9"\n[tool.ruff]\n')
        self.write("src/main.py", "SOURCE = 'source-marker'\n")
        self.write("tests/test_main.py", "import unittest\n")
        self.write("Makefile", "build:\n\techo\ntest:\n\techo\n")

    def test_contents_are_specific_and_concise(self) -> None:
        self.assertEqual(self.run_cli("--agents", "--claude")[0], 0)
        for name in ("AGENTS.md", "CLAUDE.md"):
            text = (self.root / name).read_text(encoding="utf-8")
            for expected in (
                f"# {name}", "`src/`: main source code", "make build", "make test",
                "python -m unittest discover -s tests", "Ruff configuration",
                "Requires Python >=3.9",
            ):
                self.assertIn(expected, text)
            self.assertNotIn("source-marker", text)

    def test_not_created_by_default(self) -> None:
        self.run_cli()
        self.assertFalse((self.root / "AGENTS.md").exists())
        self.assertFalse((self.root / "CLAUDE.md").exists())

    def test_handwritten_files_survive_force(self) -> None:
        self.write("CLAUDE.md", "my own rules\n")
        code, _, stderr = self.run_cli("--claude", "--force")
        self.assertEqual(code, 1)
        self.assertIn("not generated by contextsync", stderr)
        self.assertEqual((self.root / "CLAUDE.md").read_text(encoding="utf-8"), "my own rules\n")
        self.assertFalse((self.root / contextsync.DEFAULT_OUTPUT).exists())
        # Without --claude, hand-written instructions are useful context.
        self.assertIn("my own rules", self.generate())

    def test_generated_files_can_be_refreshed(self) -> None:
        self.assertEqual(self.run_cli("--agents")[0], 0)
        self.assertEqual(self.run_cli("--agents")[0], 1)
        self.assertEqual(self.run_cli("--agents", "--force")[0], 0)


class ReadmeTests(unittest.TestCase):
    def test_documented_options_match_the_parser(self) -> None:
        readme = Path(contextsync.__file__).with_name("README.md").read_text(encoding="utf-8")
        documented = set(re.findall(r"^\| `(--[\w-]+)", readme, re.MULTILINE))
        help_text = contextsync.build_parser().format_help()
        self.assertEqual(documented, set(re.findall(r"^  (?:-h, )?(--[\w-]+)", help_text, re.M)))
        self.assertIn(f"Default: {contextsync.DEFAULT_MAX_KB}.", readme)


if __name__ == "__main__":
    unittest.main()
