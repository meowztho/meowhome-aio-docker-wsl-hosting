"""Inactive runtime update orchestration; every engine boundary is mocked."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from assets.tools import hosting_provision as provision
from assets.tools.hosting_storage import MIN_SIZE, StorageSpec
from tests import test_hosting_provision as fixtures


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "full profile: requires disposable POSIX root metadata")
class RuntimeUpdateTests(unittest.TestCase):

    def setUp(self):
        fixtures.ProvisionTests.setUp(self)
        self.customer["revision"] = 4
        self.identity["profile_id"] = "isolated-v2"
        storage = self.project / ".hosting-storage"
        storage.mkdir(mode=0o700)
        (storage / ".runtime-prepare.lock").touch(mode=0o600)
        self.digest = "e" * 64
        self.sites = [{"customer_id": self.cid, "id": "c" * 32}]
        self.store.list_site_domains.return_value = self.sites
        self.layout = dict(ready=True, resource_id=self.spec.resource_id,
                           uid=23000, gid=23000, profile_id="isolated-v2")
        self.mocks["_helper"].side_effect = ["/dev/loop7", self.layout,
                                             dict(self.layout, site_ids=["c" * 32])]
        for name in ("validate_replacement", "replace_runtime", "StorageAdapter", "_require_idle_runtime"):
            patcher = patch.object(provision, name)
            self.mocks[name] = patcher.start()
            self.addCleanup(patcher.stop)
        self.events = []
        self.mocks["validate_replacement"].side_effect = lambda *a, **kw: self.events.append("validate")
        def replace(*args, **kwargs):
            self.events.append("replace")
            kwargs["check_idle"]()
            return self.project / ".hosting-runtime" / self.cid
        self.mocks["replace_runtime"].side_effect = replace
        # A missed mock must never fall through to Docker.
        patcher = patch.object(provision, "_run", side_effect=AssertionError("unexpected Docker boundary"))
        patcher.start()
        self.addCleanup(patcher.stop)

    def update(self):
        return provision.update_runtime(self.project, self.store, self.cid, 4, self.digest)

    def test_existing_v2_verifies_layout_creates_sites_then_replaces_without_allocation(self):
        helper = self.mocks["_helper"]
        responses = iter(helper.side_effect)
        def run_helper(*args, **kwargs):
            self.events.append(args[3])
            return next(responses)
        helper.side_effect = run_helper
        result = self.update()
        self.assertEqual(self.events, ["validate", "attach", "verify-layout", "sites", "replace"])
        self.assertEqual((result["updated"], result["services_started"], result["customer_status"]), (True, False, "suspended"))
        self.store.reserve_customer_runtime.assert_not_called()
        self.mocks["prepare_storage_image"].assert_not_called()
        self.mocks["publish_runtime"].assert_not_called()
        self.mocks["StorageAdapter"].return_value.inspect.assert_called_once_with(self.spec)
        self.assertGreaterEqual(self.mocks["_require_idle_runtime"].call_count, 2)
        self.mocks["validate_replacement"].assert_called_once_with(self.project, self.cid, 23000, 23000,
            self.mocks["render_runtime"].return_value, expected_manifest_sha256=self.digest)

    def test_stale_manifest_refused_before_image_or_helper(self):
        self.mocks["validate_replacement"].side_effect = ValueError("stale manifest")
        with self.assertRaisesRegex(ValueError, "stale"):
            self.update()
        for name in ("StorageAdapter", "_helper", "_volume", "replace_runtime"):
            self.mocks[name].assert_not_called()

    def test_wrong_revision_or_v1_refused_before_publication_and_helpers(self):
        for field, changed in ((self.customer, {"revision": 5}), (self.identity, {"profile_id": "isolated-v1"})):
            original = dict(field)
            field.update(changed)
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "current suspended v2"):
                self.update()
            field.clear()
            field.update(original)
        self.mocks["validate_replacement"].assert_not_called()
        self.mocks["_helper"].assert_not_called()

    def test_nonroot_engine_and_identity_collision_refuse_before_writes(self):
        with patch.object(provision.os, "geteuid", return_value=1000), self.assertRaisesRegex(ValueError, "root"):
            self.update()
        self.mocks["assert_engine"].side_effect = ValueError("wrong engine")
        with self.assertRaisesRegex(ValueError, "wrong engine"):
            self.update()
        self.mocks["assert_engine"].side_effect = None
        self.mocks["collect_unavailable_ids"].return_value = {23000}
        with self.assertRaisesRegex(ValueError, "reassignment refused"):
            self.update()
        self.mocks["validate_replacement"].assert_not_called()
        self.mocks["_helper"].assert_not_called()

    def test_late_container_reference_refused_by_publication_callback(self):
        def replace(*args, **kwargs):
            self.mocks["_require_idle_runtime"].side_effect = ValueError("container reference")
            kwargs["check_idle"]()
        self.mocks["replace_runtime"].side_effect = replace
        with self.assertRaisesRegex(ValueError, "container reference"):
            self.update()
        self.mocks["replace_runtime"].assert_called_once()

    def test_registry_or_env_change_refused_by_publication_callback(self):
        for owner in ("customer", "sites", "env"):
            with self.subTest(owner=owner):
                self.set_source_change(owner)
                with self.assertRaisesRegex(ValueError, "source changed"):
                    self.update()

    def set_source_change(self, owner):
        self.store.list_customers.return_value = [self.customer]
        self.store.list_site_domains.return_value = self.sites
        self.mocks["read_env"].return_value = self.values
        def replace(*args, **kwargs):
            if owner == "customer":
                self.store.list_customers.return_value = [dict(self.customer, revision=5)]
            elif owner == "sites":
                self.store.list_site_domains.return_value = []
            else:
                self.mocks["read_env"].return_value = dict(self.values, PUID="1001")
            kwargs["check_idle"]()
        self.mocks["replace_runtime"].side_effect = replace
        self.mocks["_helper"].side_effect = ["/dev/loop7", self.layout, dict(self.layout, site_ids=["c" * 32])]


class IdleRuntimeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.project = Path(temporary.name).resolve()
        self.configuration = self.project / ".hosting-runtime" / ("a" * 32)
        self.configuration.mkdir(parents=True)
        self.spec = StorageSpec("b" * 32, "12345678-1234-5678-1234-567812345678", MIN_SIZE, 4096)
        self.volume = "meowhome-" + self.spec.resource_id
        self.backing_image = self.project / ".hosting-storage" / (self.spec.resource_id + ".ext4")

    def inventory(self, row):
        return dict(id="a" * 64, state="exited", labels={}, cmd=[], environment=[], **row)

    def manager(self):
        host = str(self.project)
        return dict(id="a" * 64, state="running", labels={
            "com.docker.compose.service": "control", "com.docker.compose.oneoff": "False",
            "com.docker.compose.project": "meowhome",
            "com.docker.compose.project.working_dir": host,
            "com.docker.compose.project.config_files": str(self.project / "docker-compose.yml")},
            cmd=["python3", "/app/server.py"], environment=["MEOWHOME_PROJECT_DIR=/meowhome",
                "MEOWHOME_HOST_PROJECT_DIR=" + host, None],
            mounts=[dict(Type="bind", Source=host, Destination="/meowhome", RW=True, Propagation="rprivate"),
                    dict(Type="bind", Source="/var/run/docker.sock", Destination="/var/run/docker.sock", RW=True, Propagation="rprivate")],
            declared=[], binds=[host + ":/meowhome:rw", "/var/run/docker.sock:/var/run/docker.sock:rw"])

    def check(self, row):
        if "id" not in row:
            row = self.inventory(row)
        with patch.object(provision, "_run", side_effect=["a" * 64, json.dumps(row)]) as run:
            provision._require_idle_runtime(self.project, self.spec, self.configuration)
        self.assertEqual(run.call_args_list[0].args[1], ["docker", "ps", "-aq"])

    def test_verified_running_or_stopped_manager_allowed(self):
        for state in ("running", "exited", "created"):
            row = self.manager()
            row["state"] = state
            with self.subTest(state=state):
                self.check(row)

    def test_only_full_preverified_ids_can_reference_customer_storage(self):
        verified = self.inventory(dict(mounts=[dict(Type="volume", Name=self.volume)], declared=[], binds=[]))
        foreign = dict(verified, id="b" * 64)
        def observe(rows, ids):
            batches = [([r["id"][:12] for r in rows], [json.dumps(r) for r in rows])] if rows else []
            with patch.object(provision, "inspect_container_batches", return_value=batches):
                provision._require_idle_runtime(self.project, self.spec, self.configuration, verified_ids=ids)
        observe([verified], [verified["id"]])
        with self.assertRaisesRegex(ValueError, "referenced"):
            observe([verified, foreign], [verified["id"]])
        with self.assertRaisesRegex(ValueError, "disappeared"):
            observe([], [verified["id"]])
        with self.assertRaisesRegex(ValueError, "disappeared"):
            observe([dict(foreign, mounts=[])], [verified["id"]])
        with self.assertRaisesRegex(ValueError, "Invalid verified"):
            observe([verified], [verified["id"][:12]])

    @unittest.skipUnless(os.name == "posix", "POSIX daemon paths")
    def test_opaque_alias_requires_metadata_proof_even_without_declaration(self):
        alias = "/run/desktop/mnt/host/wsl/docker-desktop-bind-mounts/Ubuntu-24.04/opaque"
        image = "sha256:" + "f" * 64
        row = self.inventory(dict(mounts=[dict(Type="bind", Source=alias, Destination="/config")],
                                  declared=[], binds=[]))
        for outcome in (True, False, ValueError("metadata unavailable")):
            with self.subTest(outcome=outcome), patch.object(provision.core, "read_env",
                    return_value={"MEOWHOME_CUSTOMER_FTP_IMAGE": image}), patch.object(
                    provision, "runtime_alias_references") as verify:
                if isinstance(outcome, Exception):
                    verify.side_effect = outcome
                else:
                    verify.return_value = outcome
                if outcome is not False:
                    with self.assertRaises(ValueError):
                        self.check(row)
                else:
                    self.check(row)
                verify.assert_called_once_with(self.project, [alias], image,
                                               str(self.configuration), str(self.backing_image))

    def test_alias_inventory_checks_beyond_first_helper_limit(self):
        prefix = "/run/desktop/mnt/host/wsl/docker-desktop-bind-mounts/Ubuntu-24.04/"
        aliases = [prefix + str(i).zfill(3) for i in range(129)]
        mounts = [dict(Type="bind", Source=a, Destination="/bind/" + str(i)) for i, a in enumerate(aliases)]
        row = self.inventory(dict(mounts=mounts, declared=[], binds=[]))
        with patch.object(provision.core, "read_env", return_value={}), patch.object(
                provision, "runtime_alias_references", side_effect=[False, True]) as check:
            with self.assertRaisesRegex(ValueError, "referenced"):
                self.check(row)
            self.assertEqual([call.args[1] for call in check.call_args_list], [aliases[:128], aliases[128:]])

    def test_manager_mismatches_refused(self):
        for field, value in (("cmd", ["sh"]), ("environment", []), ("labels", {})):
            row = self.manager()
            row[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.check(row)
        for key in ("com.docker.compose.oneoff", "com.docker.compose.project.working_dir",
                    "com.docker.compose.project.config_files", "com.docker.compose.service"):
            row = self.manager()
            row["labels"][key] = "wrong"
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.check(row)

    def test_structured_manager_declarations_allowed(self):
        row = self.manager()
        row["binds"] = []
        row["declared"] = [dict(Type="bind", Source=m["Source"], Target=m["Destination"],
                                ReadOnly=False, BindOptions=dict(Propagation="rprivate"))
                           for m in row["mounts"]]
        self.check(row)

    def test_management_mount_proof_mismatches_refused(self):
        for field, value in (("RW", False), ("Propagation", "rshared"), ("Destination", "/other")):
            row = self.manager()
            row["mounts"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.check(row)
        for binds in ([], [str(self.project) + ":/meowhome:ro"],
                      [str(self.project) + ":/meowhome:rw", "/elsewhere:/meowhome:rw"]):
            row = self.manager()
            row["binds"] = binds + ["/var/run/docker.sock:/var/run/docker.sock:rw"]
            with self.subTest(binds=binds), self.assertRaises(ValueError):
                self.check(row)

    def test_short_inventory_ids_match_pinned_full_id(self):
        row = self.manager()
        with patch.object(provision, "_run", side_effect=["a" * 12, json.dumps(row)]):
            provision._require_idle_runtime(self.project, self.spec, self.configuration)
        row["id"] = "b" * 64
        with patch.object(provision, "_run", side_effect=["a" * 12, json.dumps(row)]), self.assertRaises(ValueError):
            provision._require_idle_runtime(self.project, self.spec, self.configuration)

    def test_manager_extra_customer_references_refused(self):
        for key, mount in (("mounts", dict(Type="volume", Name=self.volume)),
                           ("declared", dict(Type="volume", Source=self.volume)),
                           ("binds", self.volume + ":/data:rw"),
                           ("mounts", dict(Type="bind", Source=str(self.configuration), Destination="/extra")),
                           ("mounts", dict(Type="bind", Source=str(self.backing_image), Destination="/extra")),
                           ("declared", dict(Type="bind", Source=str(self.configuration), Target="/extra")),
                           ("binds", str(self.configuration) + ":/extra:rw")):
            row = self.manager()
            row[key].append(mount)
            with self.subTest(key=key, mount=mount), self.assertRaisesRegex(ValueError, "referenced"):
                self.check(row)

    @unittest.skipUnless(os.name == "posix", "POSIX daemon paths")
    def test_mapped_project_manager_and_customer_references(self):
        row = self.manager()
        host = "/srv/installed-meowhome"
        row = json.loads(json.dumps(row).replace(str(self.project), host))
        for extra in (None, dict(Type="bind", Source=host + "/.hosting-runtime/" + "a" * 32,
                                 Destination="/extra"), dict(Type="volume", Name=self.volume)):
            candidate = dict(row, mounts=row["mounts"] + ([extra] if extra else []))
            with patch.object(provision, "_run", side_effect=["a" * 64, json.dumps(candidate)]), patch.object(
                    provision.core, "read_env", return_value={"MEOWHOME_CUSTOMER_FTP_IMAGE": "sha256:" + "f" * 64}), patch.object(
                    provision, "canonical_host_paths", side_effect=lambda project, paths, image: dict(zip(paths, paths))):
                if extra:
                    with self.assertRaisesRegex(ValueError, "referenced"):
                        provision._require_idle_runtime(self.project, self.spec, self.configuration, host_project=host)
                else:
                    provision._require_idle_runtime(self.project, self.spec, self.configuration, host_project=host)

    @unittest.skipUnless(os.name == "posix", "POSIX daemon paths")
    def test_mapped_stopped_container_external_alias_blocks_and_resolver_failure_refuses(self):
        host = "/srv/installed-meowhome"
        target = host + "/.hosting-runtime/" + "a" * 32
        backing_image = host + "/.hosting-storage/" + self.backing_image.name
        alias = "/elsewhere/configuration"
        row = self.inventory(dict(mounts=[dict(Type="bind", Source=alias)], declared=[], binds=[]))
        image = "sha256:" + "f" * 64
        for outcome, message in (({target: target, backing_image: backing_image, alias: target}, "referenced"),
                                 ({target: target, backing_image: backing_image, alias: backing_image}, "referenced"),
                                 (ValueError("resolver failed"), "resolver failed")):
            kwargs = {"side_effect": outcome} if isinstance(outcome, Exception) else {"return_value": outcome}
            with self.subTest(message=message), patch.object(provision, "_run", side_effect=["a" * 64, json.dumps(row)]), patch.object(
                    provision.core, "read_env", return_value={"MEOWHOME_CUSTOMER_FTP_IMAGE": image}), patch.object(
                    provision, "canonical_host_paths", **kwargs) as resolve, self.assertRaisesRegex(ValueError, message):
                provision._require_idle_runtime(self.project, self.spec, self.configuration, host_project=host)
            resolve.assert_called_once_with(self.project, {target, backing_image, alias}, image)

    @unittest.skipUnless(os.name == "posix", "POSIX daemon paths")
    def test_backing_image_and_its_ancestor_refuse_all_reference_forms(self):
        for source in (self.backing_image, self.backing_image.parent):
            for key, mount in (
                ("mounts", {"Type": "bind", "Source": str(source)}),
                ("declared", {"Type": "bind", "Source": str(source)}),
                ("binds", str(source) + ":/data:ro"),
            ):
                with self.subTest(key=key, source=source), self.assertRaisesRegex(ValueError, "referenced"):
                    row = dict(mounts=[], declared=[], binds=[])
                    row[key] = [mount]
                    self.check(row)
        sibling = self.backing_image.with_name("c" * 32 + ".ext4")
        self.check(dict(mounts=[{"Type": "bind", "Source": str(sibling)}], declared=[], binds=[]))

    def test_multiple_managers_refused(self):
        row = self.manager()
        other = dict(row, id="b" * 64)
        with patch.object(provision, "_run", side_effect=["a" * 64 + "\n" + "b" * 64,
                json.dumps(row) + "\n" + json.dumps(other)]), self.assertRaises(ValueError):
            provision._require_idle_runtime(self.project, self.spec, self.configuration)

    def test_actual_declared_and_bind_volume_references_refused(self):
        for key, mount in (("mounts", {"Type": "volume", "Name": self.volume}),
                           ("declared", {"Type": "volume", "Source": self.volume}),
                           ("binds", self.volume + ":/customer:ro")):
            with self.subTest(key=key):
                row = dict(mounts=[], declared=[], binds=[])
                row[key] = [mount]
                with self.assertRaisesRegex(ValueError, "referenced"):
                    self.check(row)

    def test_bind_ancestors_descendants_and_aliases_refused(self):
        sources = [str(self.configuration), str(self.configuration.parent), str(self.configuration / "manifest.json")]
        if os.name == "posix":
            alias = self.project / "alias"
            alias.symlink_to(self.configuration, target_is_directory=True)
            sources.append(str(alias / "compose.json"))
        for source in sources:
            for key in ("mounts", "declared", "binds"):
                with self.subTest(source=source, key=key):
                    row = dict(mounts=[], declared=[], binds=[])
                    row[key] = [source + ":/configuration:ro"] if key == "binds" else [{"Type": "bind", "Source": source}]
                    with self.assertRaisesRegex(ValueError, "referenced"):
                        self.check(row)

    def test_unrelated_mounts_allowed(self):
        self.check(dict(mounts=[{"Type": "volume", "Name": "another"}, {"Type": "tmpfs"}],
                        declared=[{"Type": "bind", "Source": str(self.project / "unrelated")}],
                        binds=["another:/data:rw"]))

    def test_malformed_or_incomplete_inventory_fails_closed(self):
        for raw in ("", "not json", "[]", '{}', '{"mounts":{},"declared":[],"binds":[]}',
                    '{"mounts":[{}],"declared":[],"binds":[]}',
                    '{"mounts":[],"declared":[],"binds":["malformed"]}'):
            with self.subTest(raw=raw), patch.object(provision, "_run", side_effect=["a" * 64, raw]):
                with self.assertRaises(ValueError):
                    provision._require_idle_runtime(self.project, self.spec, self.configuration)

    def test_non_list_empty_inventory_fields_fail_closed(self):
        for key in ("mounts", "declared", "binds"):
            for value in ({}, False, 0, ""):
                row = dict(mounts=[], declared=[], binds=[])
                row[key] = value
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    self.check(row)

    def test_inventory_batches_all_containers(self):
        ids = [format(i, "064x") for i in range(51)]
        rows = [json.dumps(dict(self.inventory(dict(mounts=[], declared=[], binds=[])), id=value)) for value in ids]
        with patch.object(provision, "_run", side_effect=["\n".join(ids), "\n".join(rows[:50]), rows[-1]]) as run:
            provision._require_idle_runtime(self.project, self.spec, self.configuration)
        self.assertEqual(run.call_args_list[1].args[1][-50:], ids[:50])
        self.assertEqual(run.call_args_list[2].args[1][-1], ids[-1])

    def test_disappeared_container_retries_complete_inventory(self):
        ids = [format(i, "064x") for i in range(51)]
        rows = [json.dumps(dict(self.inventory(dict(mounts=[], declared=[], binds=[])), id=value)) for value in ids]
        with patch.object(provision, "_run", side_effect=[
                "\n".join(ids), "\n".join(rows[:50]), ValueError("inspect failed"),
                "\n".join(ids[:50]), "\n".join(rows[:50])]) as run:
            provision._require_idle_runtime(self.project, self.spec, self.configuration)
        self.assertEqual(run.call_count, 5)
        self.assertEqual(run.call_args_list[-1].args[1][-50:], ids[:50])

    def test_disappeared_container_retry_still_checks_new_references(self):
        row = dict(self.inventory(dict(mounts=[dict(Type="volume", Name=self.volume)], declared=[], binds=[])), id="b" * 64)
        with patch.object(provision, "_run", side_effect=["a" * 64, ValueError("inspect failed"),
                "b" * 64, json.dumps(row)]), self.assertRaisesRegex(ValueError, "referenced"):
            provision._require_idle_runtime(self.project, self.spec, self.configuration)

    def test_inspect_failure_without_proven_disappearance_stays_closed(self):
        for fresh in ("a" * 64, "a" * 12, "invalid"):
            with self.subTest(fresh=fresh), patch.object(provision, "_run", side_effect=[
                    "a" * 64, ValueError("inspect failed"), fresh]) as run, self.assertRaises(ValueError):
                provision._require_idle_runtime(self.project, self.spec, self.configuration)
            self.assertEqual(run.call_count, 3)

    def test_disappeared_container_retry_is_bounded_and_listing_failures_refuse(self):
        for tail in ([ValueError("listing failed")],
                     ["b" * 64, ValueError("second inspect failed")]):
            with self.subTest(tail=tail), patch.object(provision, "_run", side_effect=[
                    "a" * 64, ValueError("inspect failed"), *tail]), self.assertRaises(ValueError):
                provision._require_idle_runtime(self.project, self.spec, self.configuration)

    def test_disappeared_last_container_requires_successful_empty_listing(self):
        with patch.object(provision, "_run", side_effect=["a" * 64, ValueError("inspect failed"), ""]) as run:
            provision._require_idle_runtime(self.project, self.spec, self.configuration)
        self.assertEqual(run.call_count, 3)


if __name__ == "__main__":
    unittest.main()

