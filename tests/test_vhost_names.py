import pathlib
import tempfile
import unittest

from assets.tools.vhost_names import (
    VhostPolicyError, assert_no_conflicts, inspect_inventory, normalize_hostname,
    parse_names, patterns_overlap, primary_names, validate_change,
)


class VhostNamesTests(unittest.TestCase):
    def test_unrelated_quoted_directives_do_not_change_hostname_parsing(self):
        raw = 'ServerName example.com\nHeader set Example "quoted \\"value\\""\n'
        self.assertEqual(parse_names(raw), ("example.com",))

    def test_missing_inventory_and_oversized_include_are_refused(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            with self.assertRaises(VhostPolicyError): inspect_inventory(root)
            (root / "apache/vhosts").mkdir(parents=True)
            (root / "apache/snippets").mkdir()
            (root / "apache/vhosts/a.conf").write_text('ServerName example.com\nInclude /etc/apache2/snippets/large.conf\n')
            (root / "apache/snippets/large.conf").write_bytes(b'x' * 131073)
            with self.assertRaises(VhostPolicyError): inspect_inventory(root)
    def test_normalization_and_idna(self):
        self.assertEqual(normalize_hostname(" ExAmPlE.COM. "), "example.com")
        self.assertEqual(normalize_hostname("bücher.example"), "xn--bcher-kva.example")
        self.assertEqual(normalize_hostname("localhost"), "localhost")
        for value in ("a..b", "-bad.example", "bad-.example", "x.."):
            with self.assertRaises(VhostPolicyError): normalize_hostname(value)

    def test_quotes_comments_and_multiple_vhosts(self):
        conf = '''# ServerName ignored.invalid
<VirtualHost *:80>
 ServerName "Example.com"
 ServerAlias "www.example.com" example.net
</VirtualHost>
<VirtualHost *:443>
 ServerName example.COM.
</VirtualHost>
'''
        self.assertEqual(parse_names(conf), ("example.com", "www.example.com", "example.net"))
        self.assertEqual(primary_names(conf), ("example.com",))

    def test_dynamic_and_unsafe_constructs_fail_closed(self):
        for conf in ("ServerName ${HOST}", "Use sites", "ServerName foo\\ bar", "ServerName \"broken",
                     "ServerAlias foo.example # tenant.example"):
            with self.subTest(conf=conf), self.assertRaises(VhostPolicyError): parse_names(conf)
        with self.assertRaises(VhostPolicyError): parse_names("ServerName x\x00")

    def test_glob_overlap_intersection(self):
        self.assertTrue(patterns_overlap("*.example.com", "api.*"))
        self.assertTrue(patterns_overlap("foo?", "foo*"))
        self.assertFalse(patterns_overlap("api.example.com", "www.example.com"))
        self.assertFalse(patterns_overlap("a.example.com", "b.example.com"))
        with self.assertRaises(VhostPolicyError): normalize_hostname("a[bc].example", allow_pattern=True)

    def test_validate_change_preserves_only_existing_wildcards(self):
        before = "ServerName a.example\nServerAlias *.example.net\nInclude /etc/apache2/snippets/php-fpm.conf"
        validate_change(before, "ServerName b.example\nServerAlias *.example.net\nInclude /etc/apache2/snippets/php-fpm.conf")
        with self.assertRaises(VhostPolicyError): validate_change(None, "ServerName a.example\nServerAlias *.example.net")
        with self.assertRaises(VhostPolicyError): validate_change(before, "ServerName a.example\nServerAlias *.other.net")
        with self.assertRaises(VhostPolicyError): validate_change(None, "ServerName a.example\nServerName b.example")

    def test_unrelated_rewrite_escape_is_not_parsed_as_naming(self):
        self.assertEqual(parse_names('RewriteRule ^/x\\.(txt)$ /target [L]\nServerName site.example'), ("site.example",))

    def test_inventory_included_snippet_and_collision(self):
        with tempfile.TemporaryDirectory() as td:
            project = pathlib.Path(td)
            (project / "apache/vhosts").mkdir(parents=True)
            (project / "apache/snippets").mkdir()
            (project / "apache/vhosts/site.conf").write_text(
                "<VirtualHost *:80>\nServerName site.example\nInclude /etc/apache2/snippets/names.conf\n</VirtualHost>", encoding="utf-8")
            (project / "apache/snippets/names.conf").write_text("ServerAlias www.site.example", encoding="utf-8")
            self.assertEqual(primary_names("ServerName site.example\nInclude /etc/apache2/snippets/names.conf"), ("site.example",))
            inventory = inspect_inventory(project)
            self.assertEqual(inventory["site.conf"], ("site.example", "www.site.example"))
            (project / "apache/vhosts/other.conf").write_text("ServerName WWW.SITE.EXAMPLE", encoding="utf-8")
            with self.assertRaises(VhostPolicyError): assert_no_conflicts(inspect_inventory(project))

    def test_inventory_replacement_and_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            project = pathlib.Path(td)
            vhosts = project / "apache/vhosts"
            vhosts.mkdir(parents=True)
            inv = inspect_inventory(project, replacement=("new.conf", "ServerName new.example"))
            self.assertEqual(inv["new.conf"], ("new.example",))
            (vhosts / "bad.conf").symlink_to(project / "missing")
            with self.assertRaises(VhostPolicyError): inspect_inventory(project)

    def test_replacement_can_repair_or_remove_broken_include(self):
        with tempfile.TemporaryDirectory() as td:
            project = pathlib.Path(td)
            vhosts = project / "apache/vhosts"
            vhosts.mkdir(parents=True)
            (vhosts / "site.conf").write_text(
                "ServerName site.example\nInclude /etc/apache2/missing.conf\n")
            with self.assertRaises(VhostPolicyError): inspect_inventory(project)
            self.assertEqual(inspect_inventory(project, replacement=("site.conf", "ServerName site.example")),
                             {"site.conf": ("site.example",)})
            self.assertEqual(inspect_inventory(project, replacement=("site.conf", None)), {})

    def test_include_symlink_is_rejected_before_resolution(self):
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as outside:
            project = pathlib.Path(td)
            (project / "apache/vhosts").mkdir(parents=True)
            (project / "apache/snippets").mkdir()
            (pathlib.Path(outside) / "names.conf").write_text("ServerAlias hidden.example", encoding="utf-8")
            (project / "apache/snippets/names.conf").symlink_to(pathlib.Path(outside) / "names.conf")
            conf = "ServerName site.example\nInclude /etc/apache2/snippets/names.conf"
            with self.assertRaises(VhostPolicyError): inspect_inventory(project, replacement=("site.conf", conf))

    def test_invalid_literal_hostname_does_not_enter_pattern_path(self):
        with self.assertRaises(VhostPolicyError): normalize_hostname("-bad.example", allow_pattern=True)


if __name__ == "__main__": unittest.main()
