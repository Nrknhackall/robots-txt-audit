import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from robots_txt_audit import audit_text, audit_file

ROOT = Path(__file__).resolve().parents[1]

class RobotsAuditTests(unittest.TestCase):
    def test_valid_groups_and_sitemap(self):
        text = 'User-agent: *\nDisallow: /private/\nAllow: /private/public/\n\nUser-agent: ExampleBot\nDisallow:\nSitemap: https://example.test/sitemap.xml\n'
        r = audit_text(text)
        self.assertEqual((r.groups, r.rules, r.sitemaps, r.issues), (2, 3, 1, []))

    def test_rfc_9309_leading_wildcard_example_is_valid(self):
        r = audit_text('User-agent: *\nDisallow: *.gif$\n')
        self.assertEqual((r.groups, r.rules, r.issues), (1, 1, []))

    def test_multiple_user_agents_share_group_before_rules(self):
        r = audit_text('User-agent: BotA\nUser-agent: BotB\nDisallow: /x\n')
        self.assertEqual((r.groups, r.rules, r.issues), (1, 1, []))

    def test_only_cr_lf_and_crlf_are_record_separators(self):
        for newline in ('\r', '\n', '\r\n'):
            with self.subTest(newline=repr(newline)):
                r = audit_text(f'User-agent: *{newline}Disallow: /private{newline}')
                self.assertEqual((r.groups, r.rules, r.issues), (1, 1, []))
        for separator in ('\u2028', '\v'):
            with self.subTest(separator=repr(separator)):
                r = audit_text(f'User-agent: *{separator}Disallow: /private\n')
                self.assertEqual(r.rules, 0)
                self.assertTrue(any(issue.code == 'invalid_user_agent' for issue in r.issues))

    def test_only_space_and_tab_are_syntax_whitespace(self):
        valid = audit_text('User-agent \t: \t*\r\nDisallow \t: \t/private\t\r\n')
        self.assertEqual((valid.groups, valid.rules, valid.issues), (1, 1, []))
        for whitespace in ('\u00a0', '\v'):
            with self.subTest(whitespace=repr(whitespace)):
                before_colon = audit_text(f'User-agent{whitespace}: *\n')
                self.assertEqual([i.code for i in before_colon.issues], ['malformed_line'])
                after_colon = audit_text(f'User-agent:{whitespace}*\n')
                self.assertEqual([i.code for i in after_colon.issues], ['invalid_user_agent'])
                path_value = audit_text(f'User-agent: *\nDisallow:{whitespace}/private\n')
                self.assertEqual([i.code for i in path_value.issues], ['invalid_path_pattern'])

    def test_new_user_agent_after_rules_starts_group(self):
        r = audit_text('User-agent: A\nDisallow: /x\nUser-agent: B\nAllow: /\n')
        self.assertEqual(r.groups, 2)

    def test_rule_before_user_agent(self):
        self.assertEqual(audit_text('Disallow: /x').issues[0].code, 'rule_without_user_agent')

    def test_invalid_user_agent_and_path_pattern(self):
        r = audit_text('User-agent: bot/1\nDisallow: relative\n')
        self.assertEqual({i.code for i in r.issues}, {'invalid_user_agent', 'rule_without_user_agent'})
        r2 = audit_text('User-agent: bot\nDisallow: /bad%ZZ\n')
        self.assertEqual(r2.issues[0].code, 'invalid_path_pattern')
        del_char = audit_text('User-agent: bot\nDisallow: /bad' + chr(0x7f) + 'path\n')
        self.assertEqual(del_char.issues[0].code, 'invalid_path_pattern')

    def test_invalid_sitemap_url_is_not_fetched(self):
        r = audit_text('Sitemap: relative.xml\n')
        self.assertEqual(r.issues[0].code, 'invalid_sitemap_url')

    def test_sitemap_url_rejects_malformed_percent_encoding(self):
        for url in ('https://example.test/sitemap%ZZ.xml', 'https://example.test/%'):
            with self.subTest(url=url):
                r = audit_text(f'Sitemap: {url}\n')
                self.assertEqual(r.issues[0].code, 'invalid_sitemap_url')

    def test_unknown_extension_directive_ignored(self):
        r = audit_text('User-agent: *\nCrawl-delay: 5\n')
        self.assertEqual(r.issues, [])

    def test_malformed_line_and_comments(self):
        r = audit_text('# comment\nUser-agent: * # all bots\nno colon\nDisallow: /x # note\n')
        self.assertEqual([i.code for i in r.issues], ['malformed_line'])

    def test_file_read_only_and_values_not_reported(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'robots.txt'; content = 'User-agent: *\nDisallow: /secret/path\n'
            p.write_text(content, encoding='utf-8'); before = p.read_bytes(); r = audit_file(p)
            self.assertEqual(p.read_bytes(), before)
            self.assertNotIn('/secret/path', json.dumps(r.__dict__, default=lambda x: x.__dict__))

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as td:
            good = Path(td) / 'good.txt'; bad = Path(td) / 'bad.txt'
            good.write_text('User-agent: *\nDisallow: /private\n', encoding='utf-8')
            bad.write_text('Disallow: /private\n', encoding='utf-8')
            g = subprocess.run([sys.executable, str(ROOT / 'robots_txt_audit.py'), str(good)], capture_output=True, text=True, errors='replace')
            b = subprocess.run([sys.executable, str(ROOT / 'robots_txt_audit.py'), str(bad)], capture_output=True, text=True, errors='replace')
            self.assertEqual((g.returncode, b.returncode), (0, 1))
            self.assertNotIn('/private', b.stdout)

if __name__ == '__main__':
    unittest.main()
