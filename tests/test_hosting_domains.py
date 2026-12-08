"""Opt-in customer hostname reservations and the private VHost boundary."""
from __future__ import annotations

import multiprocessing
import hashlib
import os
import pathlib
import sqlite3
import tempfile
import threading
import time
import unittest

from assets.tools import hosting, vhost_transactions as tx


VHOST = "<VirtualHost *:80>\nServerName {name}\nDocumentRoot /var/www/site\n</VirtualHost>\n"


def _wait_for_start(path: str) -> None:
    deadline = time.monotonic() + 10
    while not pathlib.Path(path).exists() and time.monotonic() < deadline:
        time.sleep(0.002)
    if not pathlib.Path(path).exists():
        raise TimeoutError("race start signal was not published")


def _domain_race_create(project: str, customer_id: str, start: str, result: str) -> None:
    _wait_for_start(start)
    store = hosting.HostingStore(pathlib.Path(project) / "state" / "hosting.sqlite")
    try:
        value = store.create_site(customer_id, ["shared.example"])
        outcome = "created:" + value["id"]
    except hosting.ConflictError:
        outcome = "conflict"
    pathlib.Path(result).write_text(outcome, encoding="utf-8")


def _vhost_race_create(project: str, start: str, result: str) -> None:
    _wait_for_start(start)
    try:
        tx.apply_vhost(pathlib.Path(project), "shared.conf", "new", VHOST.format(name="shared.example"),
                       reload=lambda: {"ok": True})
        outcome = "created"
    except tx.VhostPolicyError:
        outcome = "conflict"
    pathlib.Path(result).write_text(outcome, encoding="utf-8")


@unittest.skipUnless(os.name == "posix", "hosting store and VHost guard require POSIX")
class HostingDomainTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="meowhome-hosting-domains-")
        self.addCleanup(self.tmp.cleanup)
        self.project = pathlib.Path(self.tmp.name)
        (self.project / "apache" / "vhosts").mkdir(parents=True)
        (self.project / "state").mkdir(mode=0o700)
        (self.project / ".env").write_text(
            f"PUID={os.getuid()}\nPGID={os.getgid()}\nMEOWHOME_CUSTOMER_DOMAINS_ENABLED=1\n", encoding="utf-8")
        self.store = hosting.HostingStore(self.project / "state" / "hosting.sqlite")
        self.store.initialize()

    def customer(self, name="Customer"):
        customer = self.store.create_customer(name)
        return self.store.set_customer_status(customer["id"], "active", customer["revision"])

    def apply_vhost(self, hostname, filename="private.conf"):
        return tx.apply_vhost(self.project, filename, "new", VHOST.format(name=hostname),
                              reload=lambda: {"ok": True})

    def set_domains_enabled(self, enabled):
        path = self.project / ".env"
        text = path.read_text(encoding="utf-8")
        path.write_text(text.replace("MEOWHOME_CUSTOMER_DOMAINS_ENABLED=1",
                                     f"MEOWHOME_CUSTOMER_DOMAINS_ENABLED={int(enabled)}"), encoding="utf-8")

    def test_site_domains_normalize_reserve_and_release_only_on_explicit_request(self):
        customer = self.customer()
        site = self.store.create_site(customer["id"], ["WWW.Example.COM.", "example.net", "www.example.com"])
        self.assertEqual(site["customer_id"], customer["id"])
        self.assertEqual(site["kind"], "site")
        self.assertEqual(site["revision"], 1)
        self.assertEqual(site["hostnames"], ["example.net", "www.example.com"])

        same = self.store.set_site_domains(site["id"], ["WWW.EXAMPLE.COM", "example.net"], site["revision"])
        self.assertEqual(same, site, "normalized no-op must not advance the resource revision")
        changed = self.store.set_site_domains(site["id"], ["new.example"], site["revision"])
        self.assertEqual((changed["hostnames"], changed["revision"]), (["new.example"], 2))
        released = self.store.release_site_domains(site["id"], changed["revision"])
        self.assertEqual((released["hostnames"], released["revision"]), ([], 3))
        self.assertEqual(self.store.list_site_domains(), [released], "released sites remain visible")

        international = self.store.create_site(customer["id"], ["BÜCHER.example"])
        self.assertEqual(international["hostnames"], ["xn--bcher-kva.example"])
        no_op = self.store.set_site_domains(international["id"], ["xn--bcher-kva.example"], international["revision"])
        self.assertEqual(no_op, international)
        with self.assertRaises(hosting.ConflictError):
            self.store.create_site(self.customer("IDNA collision")["id"], ["bücher.example"])

    def test_domain_claims_conflict_across_customers_and_private_vhosts(self):
        first = self.customer("First")
        second = self.customer("Second")
        self.store.create_site(first["id"], ["owned.example"])
        with self.assertRaises(hosting.ConflictError):
            self.store.create_site(second["id"], ["OWNED.EXAMPLE."])
        self.assertEqual(len(self.store.list_site_domains()), 1, "conflicting create must not leak a resource")

        self.apply_vhost("private.example")
        with self.assertRaises(hosting.ConflictError):
            self.store.create_site(second["id"], ["private.example"])
        self.assertEqual(len(self.store.list_site_domains()), 1, "private-name conflict must not leak a resource")
        site = self.store.create_site(second["id"], ["customer.example"])
        with self.assertRaises(tx.VhostPolicyError):
            self.apply_vhost("customer.example", "customer.conf")
        self.assertEqual(self.store.set_customer_status(first["id"], "suspended", first["revision"])["status"], "suspended")
        with self.assertRaises(hosting.ConflictError):
            self.store.create_site(second["id"], ["owned.example"])
        self.assertEqual(site["hostnames"], ["customer.example"])

        # Disabling new customer domain operations must not make existing claims
        # available to private VHosts.
        self.set_domains_enabled(False)
        with self.assertRaises(tx.VhostPolicyError):
            self.apply_vhost("customer.example", "disabled.conf")

    def test_stale_revision_wrong_kind_and_unreleased_domains_are_rejected(self):
        customer = self.customer()
        site = self.store.create_site(customer["id"], ["held.example"])
        with self.assertRaises(hosting.ConflictError):
            self.store.set_site_domains(site["id"], ["new.example"], site["revision"] + 1)
        non_site = self.store.reserve_resource(customer["id"], "ftp")
        with self.assertRaises((hosting.ConflictError, hosting.NotFoundError)):
            self.store.set_site_domains(non_site["id"], ["ftp.example"], non_site["revision"])
        with self.assertRaises(hosting.ConflictError):
            self.store.create_site(customer["id"], ["held.example"])
        released = self.store.release_site_domains(site["id"], site["revision"])
        other = self.customer("Other")
        self.assertEqual(self.store.create_site(other["id"], ["held.example"])["hostnames"], ["held.example"])
        self.assertEqual(released["hostnames"], [])

    def test_wildcard_private_vhost_and_included_names_reserve_matching_hosts(self):
        snippets = self.project / "apache" / "snippets"
        snippets.mkdir()
        (snippets / "names.conf").write_text("ServerAlias *.wild.example\n", encoding="utf-8")
        (self.project / "apache" / "vhosts" / "wild.conf").write_text(
            "<VirtualHost *:80>\nServerName wildcard-owner.example\nInclude /etc/apache2/snippets/names.conf\n</VirtualHost>\n",
            encoding="utf-8")
        customer = self.customer()
        with self.assertRaises(hosting.ConflictError):
            self.store.create_site(customer["id"], ["one.wild.example"])
        # The literal dot in *.wild.example means the apex is outside the glob.
        self.assertEqual(self.store.create_site(customer["id"], ["wild.example"])["hostnames"], ["wild.example"])
        with self.assertRaises((hosting.StoreError, hosting.ConflictError, ValueError)):
            self.store.create_site(customer["id"], ["*.customer.example"])
        too_many = [f"name-{index}.customer.example" for index in range(101)]
        with self.assertRaises((hosting.StoreError, ValueError)):
            self.store.create_site(customer["id"], too_many)

    def test_enabled_domain_policy_fails_closed_on_missing_store(self):
        project = self.project / "without-store"
        (project / "apache" / "vhosts").mkdir(parents=True)
        (project / ".env").write_text(
            f"PUID={os.getuid()}\nPGID={os.getgid()}\nMEOWHOME_CUSTOMER_DOMAINS_ENABLED=1\n", encoding="utf-8")
        with self.assertRaises((tx.VhostPolicyError, hosting.StoreError)):
            tx.apply_vhost(project, "private.conf", "new", VHOST.format(name="private.example"),
                           reload=lambda: {"ok": True})
        self.assertFalse((project / "apache" / "vhosts" / "private.conf").exists())
        (project / ".env").write_text(
            f"PUID={os.getuid()}\nPGID={os.getgid()}\nMEOWHOME_CUSTOMER_DOMAINS_ENABLED=0\n", encoding="utf-8")
        self.assertEqual(tx.apply_vhost(project, "private.conf", "new", VHOST.format(name="private.example"),
                                        reload=lambda: {"ok": True}),
                         {"ok": True, "changed": True})

    def test_bad_present_registry_blocks_activation_and_preserves_private_file_even_when_disabled(self):
        self.apply_vhost("private.example")
        private_path = self.project / "apache" / "vhosts" / "private.conf"
        original_private = private_path.read_bytes()
        private_revision = hashlib.sha256(original_private).hexdigest()
        proposed = VHOST.format(name="updated-private.example")
        database = self.project / "state" / "hosting.sqlite"
        valid_database = database.read_bytes()

        def corrupt_file():
            database.write_bytes(b"not a SQLite database")
            database.chmod(0o600)

        def legacy_schema():
            con = sqlite3.connect(database)
            try:
                con.execute("DROP TABLE customer_ftp_endpoints")
                con.execute("DROP TABLE customer_lifecycle")
                con.execute("DROP TABLE customer_runtime")
                con.execute("DROP TABLE customer_storage")
                con.execute("DROP TABLE site_domains")
                con.execute("PRAGMA user_version=2")
                con.commit()
            finally:
                con.close()
            database.chmod(0o600)

        def permissive_mode():
            database.chmod(0o644)

        for label, invalidate in (("corrupt", corrupt_file), ("legacy", legacy_schema),
                                  ("permissive", permissive_mode)):
            with self.subTest(registry=label):
                database.write_bytes(valid_database)
                database.chmod(0o600)
                invalidate()
                self.set_domains_enabled(False)
                with self.assertRaises(tx.VhostPolicyError):
                    tx.validate_activation(self.project)
                self.assertEqual(private_path.read_bytes(), original_private)
                with self.assertRaises(tx.VhostPolicyError):
                    tx.apply_vhost(self.project, "private.conf", private_revision, proposed,
                                   reload=lambda: {"ok": True})
                self.assertEqual(private_path.read_bytes(), original_private)

        database.write_bytes(valid_database)
        database.chmod(0o600)

    def test_lost_registry_with_opt_in_enabled_refuses_activation_and_preserves_private_file(self):
        self.apply_vhost("private.example")
        private_path = self.project / "apache" / "vhosts" / "private.conf"
        original_private = private_path.read_bytes()
        revision = hashlib.sha256(original_private).hexdigest()
        (self.project / "state" / "hosting.sqlite").unlink()
        self.set_domains_enabled(True)
        with self.assertRaises(tx.VhostPolicyError):
            tx.validate_activation(self.project)
        with self.assertRaises(tx.VhostPolicyError):
            tx.apply_vhost(self.project, "private.conf", revision, VHOST.format(name="changed.example"),
                           reload=lambda: {"ok": True})
        self.assertEqual(private_path.read_bytes(), original_private)

    def test_duplicate_or_invalid_domain_flag_fails_closed_without_registry(self):
        project = self.project / "invalid-config"
        vhosts = project / "apache" / "vhosts"
        vhosts.mkdir(parents=True)
        env = project / ".env"
        base = f"PUID={os.getuid()}\nPGID={os.getgid()}\n"
        for label, setting in (("invalid", "MEOWHOME_CUSTOMER_DOMAINS_ENABLED=maybe\n"),
                               ("duplicate", "MEOWHOME_CUSTOMER_DOMAINS_ENABLED=0\nMEOWHOME_CUSTOMER_DOMAINS_ENABLED=1\n")):
            with self.subTest(setting=label):
                env.write_text(base + setting, encoding="utf-8")
                with self.assertRaises(tx.VhostPolicyError):
                    tx.validate_activation(project)
                with self.assertRaises(tx.VhostPolicyError):
                    tx.apply_vhost(project, "private.conf", "new", VHOST.format(name="private.example"),
                                   reload=lambda: {"ok": True})
                self.assertFalse((vhosts / "private.conf").exists())

    def test_create_and_private_vhost_race_have_one_namespace_winner(self):
        customer = self.customer()
        start = self.project / "go"
        domain_result = self.project / "domain.result"
        vhost_result = self.project / "vhost.result"
        context = multiprocessing.get_context("fork")
        processes = [
            context.Process(target=_domain_race_create,
                                    args=(str(self.project), customer["id"], str(start), str(domain_result))),
            context.Process(target=_vhost_race_create,
                                    args=(str(self.project), str(start), str(vhost_result))),
        ]
        for process in processes:
            process.start()
        start.touch()
        try:
            for process in processes:
                process.join(15)
                self.assertFalse(process.is_alive(), "namespace race deadlocked")
                self.assertEqual(process.exitcode, 0)
        finally:
            for process in processes:
                if process.is_alive():
                    process.terminate()
                    process.join(5)
        outcomes = [domain_result.read_text(), vhost_result.read_text()]
        self.assertEqual(sum(value == "conflict" for value in outcomes), 1, outcomes)
        self.assertEqual(sum(value.startswith("created") for value in outcomes), 1, outcomes)

    def test_two_processes_contending_for_same_customer_hostname_have_one_winner(self):
        customer = self.customer()
        context = multiprocessing.get_context("fork")
        start = self.project / "domains-go"
        results = [self.project / "domain-a.result", self.project / "domain-b.result"]
        processes = [context.Process(target=_domain_race_create,
                                     args=(str(self.project), customer["id"], str(start), str(result)))
                     for result in results]
        for process in processes:
            process.start()
        start.touch()
        try:
            for process in processes:
                process.join(15)
                self.assertFalse(process.is_alive(), "customer domain race deadlocked")
                self.assertEqual(process.exitcode, 0)
        finally:
            for process in processes:
                if process.is_alive():
                    process.terminate()
                    process.join(5)
        outcomes = [result.read_text(encoding="utf-8") for result in results]
        self.assertEqual(sum(value.startswith("created:") for value in outcomes), 1, outcomes)
        self.assertEqual(outcomes.count("conflict"), 1, outcomes)

    def test_customer_operation_and_domain_update_contention_completes_without_deadlock(self):
        customer = self.customer()
        principal = self.store.create_principal(customer["id"], "domain-owner")
        token = self.store.issue_session(principal["id"])["token"]
        site = self.store.create_site(customer["id"], ["before.example"])
        permit_entered = threading.Event()
        release_permit = threading.Event()
        updated = threading.Event()
        errors = []

        def operate():
            try:
                with self.store.customer_operation(token, "site.read", site["id"]):
                    permit_entered.set()
                    if not release_permit.wait(5):
                        raise TimeoutError("test did not release customer operation")
            except BaseException as exc:
                errors.append(exc)

        def change_domains():
            try:
                self.store.set_site_domains(site["id"], ["after.example"], site["revision"])
                updated.set()
            except BaseException as exc:
                errors.append(exc)

        operation = threading.Thread(target=operate)
        mutation = threading.Thread(target=change_domains)
        operation.start()
        self.assertTrue(permit_entered.wait(5))
        mutation.start()
        try:
            self.assertFalse(updated.wait(0.15), "domain mutation should wait for the active store transaction")
        finally:
            release_permit.set()
        operation.join(5)
        mutation.join(5)
        self.assertFalse(operation.is_alive(), "customer operation deadlocked")
        self.assertFalse(mutation.is_alive(), "domain update deadlocked")
        self.assertEqual(errors, [])
        self.assertTrue(updated.is_set())


if __name__ == "__main__":
    unittest.main()
