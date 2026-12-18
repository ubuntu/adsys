import base64
import datetime
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import ANY, Mock, patch

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID


# Exercise the real extension and cache logic without Samba or TDB services.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'python'))
with patch.dict('sys.modules', {
    'samba': Mock(),
    'samba.auth': Mock(),
    'samba.common': Mock(),
    'samba.credentials': Mock(),
    'samba.dcerpc': Mock(),
    'samba.gpo': Mock(),
    'samba.ndr': Mock(),
    'samba.net': Mock(),
    'samba.param': Mock(),
    'samba.samba3': Mock(),
    'ldb': Mock(SCOPE_SUBTREE=2, SCOPE_BASE=0),
    'tdb': Mock(),
    'vendor_samba.gp.util.logging': Mock(),
}):
    from vendor_samba.gp import gpclass

    spec = importlib.util.spec_from_file_location(
        'autoenroll', Path(__file__).resolve().parents[1] /
        'python/vendor_samba/gp/gp_cert_auto_enroll_ext.py')
    autoenroll = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(autoenroll)


def certificate(name, parent=None, *, path_length=None, expired=False, ca=True):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (x509.CertificateBuilder()
               .subject_name(subject)
               .issuer_name(parent[0].subject if parent else subject)
               .public_key(key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(now - datetime.timedelta(days=2))
               .not_valid_after(now + datetime.timedelta(days=-1 if expired else 30))
               .add_extension(x509.BasicConstraints(ca, path_length), critical=True)
               .add_extension(x509.KeyUsage(
                   digital_signature=True, content_commitment=False,
                   key_encipherment=False, data_encipherment=False,
                   key_agreement=False, key_cert_sign=ca, crl_sign=ca,
                   encipher_only=False, decipher_only=False), critical=True))
    return builder.sign(parent[1] if parent else key, hashes.SHA256()), key


def der(cert):
    return cert[0].public_bytes(Encoding.DER)


class DirectoryCAChainTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = certificate('Root')
        cls.intermediate = certificate('Intermediate', cls.root)
        cls.issuer = certificate('Issuing CA', cls.intermediate)
        cls.direct_issuer = certificate('Issuing CA', cls.root)

    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.trust_dir = self.work.name
        self.ndes = patch.object(autoenroll.requests, 'get',
                                 side_effect=requests.exceptions.SSLError('untrusted root')).start()
        self.addCleanup(patch.stopall)

    def directory(self, roots=(), intermediates=()):
        ldb = Mock()
        ldb.get_config_basedn.return_value = 'CN=Configuration,DC=forest,DC=test'

        def search(dn, scope, expression, attrs):
            self.assertEqual(scope, 2)
            self.assertEqual(expression, '(cACertificate=*)')
            self.assertEqual(attrs, ['cACertificate'])
            self.assertTrue(dn.endswith(
                ',CN=Public Key Services,CN=Services,CN=Configuration,DC=forest,DC=test'))
            values = roots if dn.startswith('CN=Certification Authorities,') else intermediates
            if isinstance(values, Exception):
                raise values
            return [{'cACertificate': [der(cert) for cert in values]}]

        ldb.search.side_effect = search
        return ldb

    def authority(self, cert, name='Issuing CA'):
        return {'name': name, 'hostname': 'ca.test',
                'cACertificate': base64.b64encode(der(cert)).decode()}

    def fetch(self, issuer, directory):
        ca = self.authority(issuer)
        files = autoenroll.get_directory_ca_files(ca, directory, self.trust_dir)
        if files:
            autoenroll.write_directory_ca_files(files)
        else:
            files = autoenroll.getca(ca, 'https://ca.test/ndes', self.trust_dir)
        actual = []
        for path in files:
            with open(path, 'rb') as source:
                actual.append(x509.load_pem_x509_certificate(source.read()).public_bytes(Encoding.DER))
        return actual

    def test_two_and_three_tier_chains_do_not_contact_ndes(self):
        for issuer, intermediates, expected in (
            (self.direct_issuer, (), [self.direct_issuer, self.root]),
            (self.issuer, (self.intermediate,), [self.issuer, self.intermediate, self.root]),
        ):
            with self.subTest(length=len(expected)):
                actual = self.fetch(issuer, self.directory((self.root,), intermediates))
                self.assertEqual(actual, [der(cert) for cert in expected])
        self.ndes.assert_not_called()

    def test_missing_aia_does_not_prevent_two_tier_enrollment(self):
        actual = self.fetch(self.direct_issuer,
                            self.directory((self.root,), RuntimeError('No such object')))
        self.assertEqual(actual, [der(self.direct_issuer), der(self.root)])
        self.ndes.assert_not_called()

    def test_no_published_roots_skips_aia(self):
        directory = self.directory(intermediates=(self.root,))
        self.assertEqual(self.fetch(self.direct_issuer, directory), [der(self.direct_issuer)])
        directory.search.assert_called_once_with(
            'CN=Certification Authorities,CN=Public Key Services,CN=Services,'
            'CN=Configuration,DC=forest,DC=test', 2, '(cACertificate=*)', ['cACertificate'])
        self.ndes.assert_called_once()

    def test_same_subject_search_reaches_fallback_when_budget_expires(self):
        renewed = [certificate('Renewed CA') for _ in range(5)]
        issuer = certificate('Issuing CA', renewed[0])
        directory = self.directory((self.root,), renewed)
        clock = Mock(side_effect=[0] + [1] * 40 + [3])
        with patch.object(autoenroll, 'monotonic', clock), \
                patch.object(autoenroll, 'run') as verify, \
                patch.object(autoenroll.log, 'warn') as warn:
            self.assertEqual(self.fetch(issuer, directory), [der(issuer)])
        warn.assert_any_call(
            'Could not build the CA chain from Active Directory: Directory CA chain search timed out')
        verify.assert_not_called()
        self.ndes.assert_called_once()

    def test_openssl_shares_the_search_deadline(self):
        now = 0

        def verify(*args, **kwargs):
            nonlocal now
            now = 3
            return Mock(returncode=0)

        with patch.object(autoenroll, 'monotonic', side_effect=lambda: now), \
                patch.object(autoenroll, 'run', side_effect=verify) as run:
            self.assertEqual(self.fetch(self.direct_issuer, self.directory((self.root,))),
                             [der(self.direct_issuer)])
        run.assert_called_once_with(ANY, stdout=autoenroll.PIPE, stderr=autoenroll.PIPE,
                                    timeout=2, check=False)
        self.ndes.assert_called_once()

    def test_path_length_counts_the_issuing_ca(self):
        for root_limit, intermediate_limit, tiers, valid in (
            (0, None, 1, True),
            (0, None, 2, False),
            (1, None, 2, True),
            (1, None, 3, False),
            (2, None, 3, True),
            (2, 0, 3, False),
            (2, 1, 3, True),
        ):
            with self.subTest(root_limit=root_limit, intermediate_limit=intermediate_limit,
                              tiers=tiers):
                root = certificate('Root', path_length=root_limit)
                chain = [root]
                if tiers == 3:
                    chain.insert(0, certificate('Intermediate', root,
                                                path_length=intermediate_limit))
                if tiers > 1:
                    chain.insert(0, certificate('Issuer', chain[0], path_length=0))
                actual = autoenroll.directory_ca_chain(
                    self.authority(chain[0]), self.directory((root,), chain[1:-1]))
                self.assertEqual([cert.public_bytes(Encoding.DER) for cert in actual],
                                 [der(cert) for cert in chain] if valid else [])

    def test_only_the_valid_chain_is_installed(self):
        expired = certificate('Root', expired=True)
        unrelated = certificate('Unrelated')
        wrong_key = certificate('Intermediate', self.root)
        directory = self.directory(
            (expired, unrelated, self.root, self.root),
            (wrong_key, self.intermediate, self.intermediate))
        self.assertEqual(self.fetch(self.issuer, directory),
                         [der(self.issuer), der(self.intermediate), der(self.root)])
        self.ndes.assert_not_called()

    def test_unusable_directory_chains_keep_the_existing_fallback(self):
        expired = certificate('Expired', expired=True)
        short_root = certificate('Short root', path_length=0)
        intermediate = certificate('Intermediate', short_root)
        not_ca = certificate('Not a CA', ca=False)
        for name, issuer, roots, intermediates in (
            ('root only in AIA', self.direct_issuer, (), (self.root,)),
            ('root unavailable', self.direct_issuer, RuntimeError('LDAP unavailable'), ()),
            ('wrong signature', self.direct_issuer, (certificate('Root'),), ()),
            ('expired root', certificate('Issuer', expired), (expired,), ()),
            ('direct issuer path length', intermediate, (short_root,), ()),
            ('path length', certificate('Issuer', intermediate), (short_root,), (intermediate,)),
            ('not a CA', certificate('Issuer', not_ca), (not_ca,), ()),
            ('legacy single tier', self.root, (), ()),
        ):
            with self.subTest(name=name):
                self.ndes.reset_mock()
                self.assertEqual(self.fetch(issuer, self.directory(roots, intermediates)),
                                 [der(issuer)])
                self.ndes.assert_called_once()

    def test_ndes_chain_and_explicit_policy_server_still_work(self):
        self.ndes.side_effect = None
        self.ndes.return_value = Mock(
            content=der(self.root), headers={'Content-Type': 'application/x-x509-ca-cert'})
        ca = {'name': 'HTTPS policy server', 'hostname': 'ca.test'}
        directory = self.directory()
        self.assertFalse(autoenroll.get_directory_ca_files(ca, directory, self.trust_dir))
        files = autoenroll.getca(ca, 'https://ca.test/ndes', self.trust_dir)
        self.assertEqual(len(files), 1)
        directory.search.assert_not_called()
        self.ndes.assert_called_once()

    def enrollment(self):
        global_trust = Path(self.trust_dir, 'system')
        global_trust.mkdir()
        patch.object(autoenroll, 'find_global_trust_dir', return_value=global_trust).start()
        patch.object(autoenroll, 'update_ca_command', return_value='update-ca-certificates').start()
        patch.object(autoenroll, 'which', return_value='getcert').start()
        patch.object(autoenroll, 'find_cepces_submit', return_value='cepces-submit').start()
        process = Mock(returncode=0)
        process.wait.return_value = 0
        process.communicate.return_value = (b'', b'')
        popen = patch.object(autoenroll, 'Popen', return_value=process).start()
        store = Mock(snapshot=None)

        def persist(user, snapshot):
            store.snapshot = snapshot

        store.store.side_effect = persist
        store.get_gplog.side_effect = lambda user: gpclass.gp_log(user, store, store.snapshot)
        return self.open_enrollment(store), store, global_trust, popen

    def open_enrollment(self, store):
        return autoenroll.gp_cert_auto_enroll_ext(None, None, 'machine', store)

    def test_long_ca_name_can_publish_directory_trust(self):
        ext, _, global_trust, _ = self.enrollment()
        ca = self.authority(self.direct_issuer, '\u8a3c' * 60)
        with patch.object(autoenroll, 'get_supported_templates', return_value=[]):
            ext.apply('guid', ca, self.directory((self.root,)), self.trust_dir, self.trust_dir)
        root_link, = global_trust.iterdir()
        self.assertEqual(root_link.read_bytes(), self.root[0].public_bytes(Encoding.PEM))
        self.ndes.assert_not_called()

    def test_only_directory_root_is_trusted_and_legacy_links_are_retired(self):
        ext, store, global_trust, popen = self.enrollment()
        legacy_files = set()
        legacy_links = set()
        for suffix, cert in (('', self.issuer), ('.0', self.issuer), ('.1', self.intermediate)):
            legacy = Path(self.trust_dir, 'Issuing CA%s.crt' % suffix)
            legacy.write_bytes(cert[0].public_bytes(Encoding.PEM))
            legacy_link = global_trust / legacy.name
            legacy_link.symlink_to(legacy)
            legacy_files.update([legacy, legacy_link])
            legacy_links.add(legacy_link)
        other_ca = Path(self.trust_dir, 'Issuing CA.2.crt')
        other_ca.write_bytes(self.intermediate[0].public_bytes(Encoding.PEM))
        other_link = global_trust / other_ca.name
        other_link.symlink_to(other_ca)
        ca = self.authority(self.issuer)
        attribute = base64.b64encode(b'Issuing CA').decode()
        ext.cache_add_attribute('guid', attribute, json.dumps({
            **ca, 'files': sorted(map(str, legacy_files)), 'templates': [],
        }))

        def templates(server):
            self.assertEqual(server, 'ca.test')
            self.assertEqual(popen.call_args_list[0].args[0], ['update-ca-certificates'])
            links = set(global_trust.iterdir()) - legacy_links - {other_link}
            self.assertEqual(len(links), 1)
            root, = links
            self.assertTrue(root.is_symlink())
            self.assertEqual(root.read_bytes(), self.root[0].public_bytes(Encoding.PEM))
            return []

        patch.object(autoenroll, 'get_supported_templates', side_effect=templates).start()
        ext.apply('guid', ca, self.directory((self.root,), (self.intermediate,)),
                  self.trust_dir, self.trust_dir)
        self.assertFalse(any(call.args[0][0] == 'getcert' for call in popen.call_args_list))
        self.assertTrue(all(not os.path.lexists(path) for path in legacy_files))
        data = self.open_enrollment(store).cache_get_attribute_value('guid', attribute)
        files = json.loads(data)['files']
        self.assertEqual(len(files), 4)
        self.ndes.assert_not_called()

        # Each enrollment owns its copies, even when two CAs share a root.
        other = autoenroll.get_directory_ca_files(self.authority(self.direct_issuer, 'Other CA'),
                                                self.directory((self.root,)), self.trust_dir)
        autoenroll.write_directory_ca_files(other)
        ext.unapply('guid', attribute, data)
        self.assertTrue(all(not os.path.lexists(path) for path in files))
        self.assertTrue(all(os.path.isfile(path) for path in other))
        self.assertEqual(set(global_trust.iterdir()), {other_link})
        self.assertTrue(other_link.is_file())

    def test_legacy_numbered_link_must_still_point_to_cached_source(self):
        ext, _, global_trust, _ = self.enrollment()
        ca = self.authority(self.direct_issuer)
        legacy = Path(self.trust_dir, 'Issuing CA.0.crt')
        legacy.touch()
        other_ca = Path(self.trust_dir, 'Other CA.crt')
        other_ca.touch()
        link = global_trust / legacy.name
        link.symlink_to(other_ca)
        attribute = base64.b64encode(ca['name'].encode()).decode()
        ext.cache_add_attribute('guid', attribute, json.dumps({
            **ca, 'files': [str(legacy), str(link)], 'templates': [],
        }))
        with patch.object(autoenroll, 'get_supported_templates', return_value=[]):
            ext.apply('guid', ca, self.directory((self.root,)), self.trust_dir, self.trust_dir)
        self.assertEqual(link.readlink(), other_ca)
        self.assertTrue(legacy.is_file())

    def test_unchanged_root_skips_refresh_but_interrupted_repair_retries(self):
        ext, store, global_trust, popen = self.enrollment()
        ca = self.authority(self.direct_issuer)

        def apply(ext, directory):
            ext.apply('guid', ca, directory, self.trust_dir, self.trust_dir)

        with patch.object(autoenroll, 'get_supported_templates', return_value=[]):
            apply(ext, self.directory((self.root,)))
            popen.reset_mock()
            apply(self.open_enrollment(store), self.directory((self.root,)))
            popen.assert_not_called()

            link, = global_trust.iterdir()
            link.unlink()
            with patch.object(popen.return_value, 'wait', side_effect=SystemExit):
                with self.assertRaises(SystemExit):
                    apply(self.open_enrollment(store), self.directory((self.root,)))
            self.assertTrue(link.is_file())
            popen.assert_called_once_with(['update-ca-certificates', '--fresh'])

            popen.reset_mock()
            apply(self.open_enrollment(store), self.directory())
            popen.assert_called_once_with(['update-ca-certificates', '--fresh'])
            popen.reset_mock()
            apply(self.open_enrollment(store), self.directory((self.root,)))
            popen.assert_not_called()

    def test_failed_discovery_rolls_back_before_retry_with_a_different_root(self):
        ext, store, global_trust, popen = self.enrollment()
        legacy = Path(self.trust_dir, 'Issuing CA.crt')
        legacy.write_bytes(self.issuer[0].public_bytes(Encoding.PEM))
        (global_trust / legacy.name).symlink_to(legacy)
        lookup = patch.object(autoenroll, 'get_supported_templates',
                              side_effect=RuntimeError('CEP unavailable')).start()
        with self.assertRaisesRegex(RuntimeError, 'CEP unavailable'):
            ext.apply('guid', self.authority(self.direct_issuer), self.directory((self.root,)),
                      self.trust_dir, self.trust_dir)
        self.assertFalse(self.open_enrollment(store).cache_get_all_attribute_values('guid'))
        self.assertEqual(list(global_trust.iterdir()), [global_trust / legacy.name])
        self.assertFalse(list(Path(self.trust_dir).glob('*.directory.*.crt')))
        popen.assert_called_with(['update-ca-certificates', '--fresh'])

        root = certificate('New root')
        issuer = certificate('Issuing CA', root)
        lookup.side_effect = None
        lookup.return_value = []
        ext.apply('guid', self.authority(issuer), self.directory((root,)),
                  self.trust_dir, self.trust_dir)
        ext.clean('guid', remove=list(ext.cache_get_all_attribute_values('guid')))
        self.assertFalse(list(global_trust.iterdir()))
        self.assertFalse(list(Path(self.trust_dir).glob('*.crt')))

    def test_cached_lookup_installs_replacement_root_before_discovery(self):
        ext, store, global_trust, popen = self.enrollment()
        lookup = patch.object(autoenroll, 'get_supported_templates', return_value=[]).start()
        ca = self.authority(self.direct_issuer)
        ext.apply('guid', ca, self.directory((self.root,)), self.trust_dir, self.trust_dir)
        old_paths = set(global_trust.iterdir())
        root = certificate('New root')
        issuer = certificate('Issuing CA', root)
        new_pem = root[0].public_bytes(Encoding.PEM)

        lookup.side_effect = RuntimeError('CEP unavailable')
        previous_cache = ext.cache_get_all_attribute_values('guid')
        with self.assertRaisesRegex(RuntimeError, 'CEP unavailable'):
            ext.apply('guid', self.authority(issuer), self.directory((root,)),
                      self.trust_dir, self.trust_dir)
        self.assertEqual(self.open_enrollment(store).cache_get_all_attribute_values('guid'),
                         previous_cache)
        self.assertEqual(set(global_trust.iterdir()), old_paths)

        def templates(server):
            self.assertEqual(server, ca['hostname'])
            popen.assert_called_with(['update-ca-certificates'])
            new_link, = set(global_trust.iterdir()) - old_paths
            self.assertEqual(new_link.read_bytes(), new_pem)
            return []

        lookup.reset_mock(side_effect=True)
        lookup.side_effect = templates
        ext.apply('guid', self.authority(issuer), self.directory((root,)),
                  self.trust_dir, self.trust_dir)
        lookup.assert_called_once()
        link, = global_trust.iterdir()
        self.assertEqual(link.read_bytes(), new_pem)
        ext = self.open_enrollment(store)
        ((attribute, data),) = ext.cache_get_all_attribute_values('guid').items()
        self.assertIn(str(link), json.loads(data)['files'])
        self.assertNotIn('retired_directory_files', json.loads(data))
        ext.clean('guid', remove=attribute)
        self.assertFalse(list(global_trust.iterdir()))

    def test_interrupted_publication_can_be_unenrolled_or_retried(self):
        for retry in (False, True):
            with self.subTest(retry=retry):
                with tempfile.TemporaryDirectory() as self.trust_dir:
                    ext, store, global_trust, popen = self.enrollment()
                    lookup = patch.object(autoenroll, 'get_supported_templates',
                                          side_effect=SystemExit).start()
                    with self.assertRaises(SystemExit):
                        ext.apply('guid', self.authority(self.direct_issuer),
                                  self.directory((self.root,)), self.trust_dir, self.trust_dir)
                    interrupted_link, = global_trust.iterdir()
                    ext = self.open_enrollment(store)
                    if retry:
                        root = certificate('New root')
                        issuer = certificate('Issuing CA', root)
                        lookup.side_effect = None
                        lookup.return_value = []
                        ext.apply('guid', self.authority(issuer), self.directory((root,)),
                                  self.trust_dir, self.trust_dir)
                        current_link, = global_trust.iterdir()
                        self.assertNotEqual(current_link, interrupted_link)
                        self.assertFalse(interrupted_link.is_symlink())
                        ext = self.open_enrollment(store)
                    ext.clean('guid', remove=list(ext.cache_get_all_attribute_values('guid')))
                    self.assertFalse(list(global_trust.iterdir()))
                    self.assertFalse(list(Path(self.trust_dir).glob('*.crt')))
                    popen.assert_called_with(['update-ca-certificates', '--fresh'])

    def test_reenrollment_preserves_cached_trust_when_directory_is_unavailable(self):
        for enforce in (False, True):
            with self.subTest(enforce=enforce):
                with tempfile.TemporaryDirectory() as self.trust_dir:
                    ext, store, global_trust, _ = self.enrollment()
                    ca = self.authority(self.direct_issuer)
                    with patch.object(autoenroll, 'get_supported_templates', return_value=[]):
                        ext.apply('guid', ca, self.directory((self.root,)),
                                  self.trust_dir, self.trust_dir)
                    ext = self.open_enrollment(store)
                    link, = global_trust.iterdir()
                    if enforce:
                        ext.gp_db.state(gpclass.GPOSTATE.ENFORCE)
                    templates = [] if enforce else [b'NewTemplate']

                    def reenroll(ca, ldb, trust_dir, private_dir, data, supported_templates, auth):
                        self.assertTrue(link.is_file())
                        data['templates'] = ['Issuing CA.' + t.decode() for t in supported_templates]

                    with patch.object(autoenroll, 'get_supported_templates', return_value=templates), \
                            patch.object(autoenroll, 'cert_enroll', side_effect=reenroll) as enroll:
                        ext.apply('guid', ca, self.directory(), self.trust_dir, self.trust_dir)
                        enroll.assert_called_once()
                    self.ndes.assert_not_called()
                    ext = self.open_enrollment(store)
                    values = ext.cache_get_all_attribute_values('guid')
                    data, = values.values()
                    self.assertIn(str(link), json.loads(data)['files'])
                    self.assertNotIn('retry_enrollment', json.loads(data))
                    ext.clean('guid', remove=list(values))
                    self.assertFalse(list(global_trust.iterdir()))


if __name__ == '__main__':
    unittest.main()
