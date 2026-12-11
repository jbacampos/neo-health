"""Testes isolados da validade e persistência da coleta."""

import importlib.util
import contextlib
import hashlib
import io
import json
import os
import sqlite3
import subprocess
import tarfile
import tempfile
import threading
import time
import unittest
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import patch


SCRIPT = os.path.join(os.path.dirname(__file__), "neo_health.py")
SPEC = importlib.util.spec_from_file_location("neo_health", SCRIPT)
neo_health = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(neo_health)


def sample(status="ok", missing=None):
    return {
        "timestamp": datetime(2026, 9, 26),
        "system": {
            "load": (0.2, 0.3, 0.4),
            "memory": {"used_mb": 100, "percent": 20},
        },
        "disks": {"/": {"percent": 30, "free": 1000}},
        "temperatures": {"cpu": None, "nvme": None},
        "updates": None,
        "docker": {
            "thingsboard": {"memory": None, "database_mb": None},
            "postgresql": {
                "memory": None, "volume_mb": None, "tables": None,
            },
        },
        "collection_status": status,
        "missing_components": missing or {},
    }


PORTS = {8080, 1883, 8883}


def disk_sample():
    return {"total": 1000, "used": 100, "free": 900, "percent": 10}


def docker_healthy():
    return {
        "daemon": "running",
        "thingsboard": {"status": "running", "health": "healthy", "memory": 100.0},
        "postgresql": {
            "status": "running",
            "health": "healthy",
            "memory": 50.0,
            "database_mb": 300.0,
            "volume_mb": 400.0,
            "tables": [],
        },
        "missing_components": {},
    }


def docker_unavailable():
    return {
        "daemon": None,
        "thingsboard": {"status": None, "health": None},
        "postgresql": {"status": None, "health": None},
        "missing_components": {
            "docker": {"status": "failed", "reason": "daemon indisponível"},
            "postgresql": {"status": "failed", "reason": "Docker indisponível"},
        },
    }


def apt_simulation(upgraded=(), phased=(), kept_back=(), security=()):
    """Saída simulada de `LC_ALL=C apt-get -s upgrade` (locale C, sem APT).

    Reproduz a classificação do APT: o bloco "kept back", o bloco
    "deferred due to phasing", o resumo e as linhas `Inst`/`Conf`.
    `security` marca quais pacotes atualizáveis vêm do pocket -security.
    """
    lines = [
        "NOTE: This is only a simulation!",
        "Reading package lists...",
        "Building dependency tree...",
        "Reading state information...",
        "Calculating upgrade...",
    ]

    if phased:
        lines.append("The following upgrades have been deferred due to phasing:")
        lines.append("  " + " ".join(phased))
        lines.append("")

    if kept_back:
        lines.append("The following packages have been kept back:")
        lines.append("  " + " ".join(kept_back))
        lines.append("")

    if upgraded:
        lines.append("The following packages will be upgraded:")
        lines.append("  " + " ".join(upgraded))

    lines.append(
        f"{len(upgraded)} upgraded, 0 newly installed, 0 to remove "
        f"and {len(phased) + len(kept_back)} not upgraded."
    )

    for name in upgraded:
        pocket = "noble-security" if name in security else "noble-updates"
        lines.append(
            f"Inst {name} [1.0-1] (2.0-1 Ubuntu:24.04/{pocket} [amd64])"
        )
        lines.append(f"Conf {name} (2.0-1 Ubuntu:24.04/{pocket} [amd64])")

    return "\n".join(lines) + "\n"


def apt_result(stdout="", returncode=0):
    """Resultado mínimo de subprocess.run para a simulação do APT."""
    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr="")


class CollectionValidityTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "health.db")

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_ok_collection_is_saved_and_schema_migration_is_idempotent(self):
        health = sample()
        self.assertEqual(neo_health.finalize_collection(health, True, self.db_path), 0)
        self.assertEqual(neo_health.finalize_collection(health, True, self.db_path), 0)
        with sqlite3.connect(self.db_path) as conn:
            rows = conn.execute(
                "SELECT collection_status, missing_components FROM health"
            ).fetchall()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0], ("ok", None))

    def test_partial_collection_persists_structured_reason(self):
        missing = {"ports": {"status": "failed", "reason": "ss retornou erro"}}
        health = sample("partial", missing)
        self.assertEqual(neo_health.finalize_collection(health, True, self.db_path), 0)
        with sqlite3.connect(self.db_path) as conn:
            status, details = conn.execute(
                "SELECT collection_status, missing_components FROM health"
            ).fetchone()
        self.assertEqual(status, "partial")
        self.assertEqual(json.loads(details), missing)

    def test_essential_failure_does_not_save(self):
        health = sample()
        health["system"]["load"] = None
        with self.assertRaises(RuntimeError):
            neo_health.finalize_collection(health, True, self.db_path)
        self.assertFalse(os.path.exists(self.db_path))

    def test_cli_exit_codes_include_persistence_failure(self):
        with patch.object(neo_health, "main", side_effect=RuntimeError("load unavailable")):
            self.assertEqual(neo_health.cli(["--save", "--db", self.db_path]), 1)
        with patch.object(neo_health, "main", return_value=0):
            self.assertEqual(neo_health.cli(["--save", "--db", self.db_path]), 0)
        with patch.object(neo_health, "main", side_effect=sqlite3.OperationalError("disk full")):
            self.assertEqual(neo_health.cli(["--save", "--db", self.db_path]), 1)

    def test_save_failure_propagates(self):
        with patch.object(neo_health, "save_health", side_effect=sqlite3.OperationalError("disk full")):
            with self.assertRaises(sqlite3.OperationalError):
                neo_health.finalize_collection(sample(), True, self.db_path)

    def test_existing_rows_default_to_ok(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("CREATE TABLE health (id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL)")
            conn.execute("INSERT INTO health (timestamp) VALUES ('2026-09-25T00:00:00')")
            neo_health.initialize_health_schema(conn)
            neo_health.initialize_health_schema(conn)
            status = conn.execute("SELECT collection_status FROM health").fetchone()[0]
        self.assertEqual(status, "ok")

    def test_legacy_malformed_volume_column_is_migrated_idempotently(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("CREATE TABLE health (id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, pg_volume_mbREAL)")
            neo_health.initialize_health_schema(conn)
            neo_health.initialize_health_schema(conn)
            columns = {row[1] for row in conn.execute("PRAGMA table_info(health)")}
        self.assertIn("pg_volume_mb", columns)
        self.assertIn("collection_status", columns)

    def test_ss_failure_is_none_and_not_an_empty_port_set(self):
        with patch.object(neo_health.subprocess, "run", side_effect=FileNotFoundError):
            self.assertIsNone(neo_health.get_listening_ports())
        self.assertIsNone(neo_health.get_closed_ports(None, {8080, 1883, 8883}))
        self.assertEqual(neo_health.get_closed_ports(set(), {8080, 1883, 8883}), {8080, 1883, 8883})
        health = sample("partial", {"ports": {"status": "failed", "reason": "ss"}})
        self.assertEqual(health["collection_status"], "partial")

    def test_unsupported_sensor_and_apt_absence_do_not_make_collection_partial(self):
        health = sample()
        health["missing_components"]["cpu_temp"] = {
            "status": "unsupported", "reason": "sensor ausente"
        }
        neo_health.get_collection_status(health)
        self.assertEqual(health["collection_status"], "ok")

    def test_docker_unavailable_is_partial_and_never_queries_postgres(self):
        with patch.object(neo_health, "docker_is_running", return_value=False), patch.object(
            neo_health, "get_postgresql_info", side_effect=AssertionError("stale query")
        ):
            docker, available = neo_health.collect_docker()
        self.assertFalse(available)
        self.assertIsNone(docker["postgresql"].get("database_mb"))
        self.assertEqual(docker["missing_components"]["docker"]["status"], "failed")

    def test_docker_unavailable_main_saves_partial_without_old_values(self):
        docker = {
            "daemon": None,
            "thingsboard": {"status": None, "health": None},
            "postgresql": {"status": None, "health": None},
            "missing_components": {
                "docker": {"status": "failed", "reason": "daemon indisponível"},
                "postgresql": {"status": "failed", "reason": "Docker indisponível"},
            },
        }
        command_result = SimpleNamespace(returncode=1, stdout="", stderr="")
        with patch.object(neo_health, "run_command", return_value="up"), patch.object(
            neo_health.os, "getloadavg", return_value=(0.1, 0.2, 0.3)
        ), patch.object(
            neo_health, "get_memory", return_value=(1000, 100, 10, 0, 0)
        ), patch.object(
            neo_health, "get_disk", return_value={"total": 1000, "used": 100, "free": 900, "percent": 10}
        ), patch.object(neo_health, "get_temperatures", return_value={}), patch.object(
            neo_health, "get_updates", return_value=None
        ), patch.object(neo_health, "collect_docker", return_value=(docker, False)), patch.object(
            neo_health, "get_listening_ports", return_value=None
        ), patch.object(neo_health, "get_tailscale_ip", return_value=None), patch.object(
            neo_health, "get_backups", return_value=None
        ), patch.object(neo_health.subprocess, "run", return_value=command_result):
            with contextlib.redirect_stdout(io.StringIO()) as output:
                result = neo_health.main(save=True, db_path=self.db_path)

        self.assertEqual(result, 0)
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT collection_status, missing_components, tb_memory_mb, "
                "pg_memory_mb, tb_database_mb, pg_volume_mb FROM health"
            ).fetchone()
        self.assertEqual(row[0], "partial")
        self.assertEqual(json.loads(row[1])["docker"]["status"], "failed")
        self.assertIn("ports", json.loads(row[1]))
        self.assertNotIn("não está escutando", output.getvalue())
        self.assertEqual(row[2:], (None, None, None, None))

    def test_stopped_container_is_health_finding_not_collection_failure(self):
        with patch.object(neo_health, "docker_is_running", return_value=True), patch.object(
            neo_health, "get_container_info", side_effect=[("running", "healthy"), ("exited", "none")]
        ), patch.object(neo_health, "get_container_memory", return_value=20), patch.object(
            neo_health, "get_postgresql_info", side_effect=AssertionError("stopped PG queried")
        ):
            docker, available = neo_health.collect_docker()
        self.assertTrue(available)
        self.assertEqual(docker["postgresql"]["status"], "exited")
        self.assertEqual(docker["missing_components"], {})
    # ----------------------------------------------------------
    # Simulação de main() com o sistema externo substituído
    # ----------------------------------------------------------

    def run_collection(
        self,
        *,
        temperatures=None,
        disks_effect=None,
        docker=None,
        docker_available=True,
        systemd_state=True,
        ports=PORTS,
        backups=None,
        run_command_error=None,
        updates=None,
        updates_unavailable=False,
    ):
        """Executa main(save=True) sem tocar o sistema real; devolve (exit, saída)."""
        command_result = SimpleNamespace(returncode=0, stdout="", stderr="")
        listening_ports = None if ports is None else set(ports)

        if updates_unavailable:
            updates_result = None
        elif updates is None:
            updates_result = {"total": 0, "important": 0}
        else:
            updates_result = updates

        with contextlib.ExitStack() as stack:
            if run_command_error is None:
                stack.enter_context(
                    patch.object(neo_health, "run_command", return_value="up")
                )
            else:
                stack.enter_context(
                    patch.object(neo_health, "run_command", side_effect=run_command_error)
                )
            stack.enter_context(
                patch.object(neo_health.os, "getloadavg", return_value=(0.1, 0.2, 0.3))
            )
            stack.enter_context(
                patch.object(neo_health, "get_memory", return_value=(1000, 100, 10, 0, 0))
            )
            if disks_effect is None:
                stack.enter_context(
                    patch.object(neo_health, "get_disk", return_value=disk_sample())
                )
            else:
                stack.enter_context(
                    patch.object(neo_health, "get_disk", side_effect=disks_effect)
                )
            stack.enter_context(
                patch.object(
                    neo_health,
                    "get_temperatures",
                    return_value={} if temperatures is None else temperatures,
                )
            )
            stack.enter_context(patch.object(
                neo_health, "get_updates", return_value=updates_result,
            ))
            stack.enter_context(
                patch.object(
                    neo_health,
                    "collect_docker",
                    return_value=(
                        docker_healthy() if docker is None else docker,
                        docker_available,
                    ),
                )
            )
            stack.enter_context(
                patch.object(neo_health, "get_listening_ports", return_value=listening_ports)
            )
            stack.enter_context(
                patch.object(neo_health, "get_tailscale_ip", return_value="100.64.0.1")
            )
            stack.enter_context(
                patch.object(neo_health, "get_systemd_unit_state", return_value=systemd_state)
            )
            stack.enter_context(patch.object(neo_health, "get_backups", return_value=backups))
            stack.enter_context(
                patch.object(neo_health.subprocess, "run", return_value=command_result)
            )

            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                result = neo_health.main(save=True, db_path=self.db_path)

        return result, output.getvalue()

    def last_row(self, columns):
        with sqlite3.connect(self.db_path) as conn:
            return conn.execute(
                f"SELECT {', '.join(columns)} FROM health ORDER BY id DESC LIMIT 1"
            ).fetchone()

    # ----------------------------------------------------------
    # P1 — falhas de ferramentas não essenciais não viram exit 1
    # ----------------------------------------------------------

    def test_p1_uptime_tool_failure_is_not_fatal(self):
        result, output = self.run_collection(
            run_command_error=subprocess.CalledProcessError(1, "uptime")
        )
        self.assertEqual(result, 0)
        status, details = self.last_row(["collection_status", "missing_components"])
        self.assertEqual(status, "partial")
        self.assertEqual(json.loads(details)["uptime"]["status"], "failed")
        self.assertIn("desconhecido", output)

    def test_p1_systemd_unavailable_is_not_fatal(self):
        result, output = self.run_collection(systemd_state=None)
        self.assertEqual(result, 0)
        status, details = self.last_row(["collection_status", "missing_components"])
        self.assertEqual(status, "partial")
        missing = json.loads(details)
        self.assertEqual(missing["tailscale"]["status"], "failed")
        self.assertEqual(missing["backup_timer"]["status"], "failed")
        self.assertIn("não foi possível consultar o systemd", output)

    def test_p1_unreadable_latest_backup_is_not_fatal(self):
        backups = {"count": 1, "latest": "/caminho/inexistente/thingsboard_x.sql.gz"}
        result, output = self.run_collection(backups=backups)
        self.assertEqual(result, 0)
        (status,) = self.last_row(["collection_status"])
        self.assertEqual(status, "ok")
        self.assertIn("não foi possível ler o backup mais recente", output)

    def test_p1_non_essential_helpers_degrade_without_raising(self):
        with patch.object(neo_health.subprocess, "run", side_effect=FileNotFoundError):
            self.assertIsNone(neo_health.get_systemd_unit_state("tailscaled"))
        with patch.object(neo_health, "run_command", side_effect=FileNotFoundError):
            self.assertIsNone(neo_health.run_command_or_none(["uptime", "-p"]))
        with patch.object(neo_health.os, "listdir", side_effect=PermissionError):
            self.assertIsNone(neo_health.get_backups(self.temp_dir.name))

    # ----------------------------------------------------------
    # P2 — o log de parcialidade reflete o status persistido
    # ----------------------------------------------------------

    def test_p2_partial_log_is_human_readable_and_matches_persisted_status(self):
        result, output = self.run_collection(ports=None)
        self.assertEqual(result, 0)
        status, details = self.last_row(["collection_status", "missing_components"])
        self.assertEqual(status, "partial")
        persisted = json.loads(details)

        # Texto legível: sem JSON interno, mas com toda a informação.
        self.assertIn("⚠ Coleta parcial", output)
        self.assertNotIn("{", output)
        self.assertNotIn('"status"', output)

        for name, item in persisted.items():
            for line in neo_health.describe_missing_components({name: item}):
                self.assertIn(line, output)

    def test_p2_unsupported_sensor_is_not_reported_as_partial(self):
        result, output = self.run_collection(temperatures={})
        self.assertEqual(result, 0)
        status, details, cpu_temp, nvme_temp = self.last_row([
            "collection_status", "missing_components", "cpu_temp", "nvme_temp",
        ])
        self.assertEqual(status, "ok")
        self.assertEqual(json.loads(details)["cpu_temp"]["status"], "unsupported")
        self.assertNotIn("Coleta parcial", output)
        self.assertIsNone(cpu_temp)
        self.assertIsNone(nvme_temp)

    # ----------------------------------------------------------
    # Atualizações: comuns são informação; segurança é destaque
    # ----------------------------------------------------------

    def test_common_updates_are_information_not_warning(self):
        result, output = self.run_collection(updates={"total": 11, "important": 0})
        self.assertEqual(result, 0)
        self.assertIn("ℹ 11 atualizações disponíveis", output)
        self.assertNotIn("⚠ 11 atualizações disponíveis", output)
        self.assertNotIn("atualizações de segurança", output)

    def test_security_updates_are_highlighted_separately(self):
        result, output = self.run_collection(updates={"total": 11, "important": 2})
        self.assertEqual(result, 0)
        self.assertIn("ℹ 11 atualizações disponíveis", output)
        self.assertIn("⚠ 2 atualizações de segurança", output)

    def test_single_common_update_uses_singular(self):
        result, output = self.run_collection(updates={"total": 1, "important": 0})
        self.assertEqual(result, 0)
        self.assertIn("ℹ 1 atualização disponível", output)
        self.assertNotIn("⚠ 1", output)

    def test_up_to_date_system_keeps_ok_indicator(self):
        result, output = self.run_collection(updates={"total": 0, "important": 0})
        self.assertEqual(result, 0)
        self.assertIn("✓ sistema atualizado", output)
        self.assertNotIn("atualizações disponíveis", output)

    # ----------------------------------------------------------
    # Atualizações retidas (phasing / kept back) não alertam
    # ----------------------------------------------------------

    def updates_row(self):
        return self.last_row([
            "updates_available", "updates_important",
            "updates_phased", "updates_kept_back",
        ])

    def test_phasing_only_does_not_alert_and_keeps_diagnosis(self):
        updates = {
            "total": 0,
            "important": 0,
            "phased": 4,
            "kept_back": 0,
            "phased_packages": ["libdrm-amdgpu1", "libdrm-common",
                                "libdrm-intel1", "libdrm2"],
            "kept_back_packages": [],
        }
        result, output = self.run_collection(updates=updates)
        self.assertEqual(result, 0)
        self.assertIn("✓ sistema atualizado", output)
        self.assertNotIn("atualizações disponíveis", output)
        self.assertNotIn("atualizações de segurança", output)
        self.assertIn("4 phasing", output)
        self.assertNotIn("kept back", output)
        self.assertEqual(self.updates_row(), (0, 0, 4, 0))

    def test_kept_back_only_does_not_alert_and_keeps_diagnosis(self):
        updates = {
            "total": 0,
            "important": 0,
            "phased": 0,
            "kept_back": 3,
            "phased_packages": [],
            "kept_back_packages": ["libegl-mesa0", "libgbm1", "mesa-libgallium"],
        }
        result, output = self.run_collection(updates=updates)
        self.assertEqual(result, 0)
        self.assertIn("✓ sistema atualizado", output)
        self.assertNotIn("atualizações disponíveis", output)
        self.assertIn("3 kept back", output)
        self.assertNotIn("phasing", output)
        self.assertEqual(self.updates_row(), (0, 0, 0, 3))

    def test_neo_current_situation_alerts_about_nothing(self):
        updates = {
            "total": 0,
            "important": 0,
            "phased": 4,
            "kept_back": 3,
            "phased_packages": ["libdrm-amdgpu1", "libdrm-common",
                                "libdrm-intel1", "libdrm2"],
            "kept_back_packages": ["libegl-mesa0", "libgbm1", "mesa-libgallium"],
        }
        result, output = self.run_collection(updates=updates)
        self.assertEqual(result, 0)
        self.assertIn("✓ sistema atualizado", output)
        self.assertNotIn("atualizações disponíveis", output)
        self.assertNotIn("atualizações de segurança", output)
        self.assertIn("4 phasing, 3 kept back", output)
        self.assertEqual(self.updates_row(), (0, 0, 4, 3))

    def test_mixed_situation_alerts_only_the_applicable_count(self):
        updates = {
            "total": 2,
            "important": 1,
            "phased": 4,
            "kept_back": 3,
            "phased_packages": ["libdrm-amdgpu1", "libdrm-common",
                                "libdrm-intel1", "libdrm2"],
            "kept_back_packages": ["libegl-mesa0", "libgbm1", "mesa-libgallium"],
        }
        result, output = self.run_collection(updates=updates)
        self.assertEqual(result, 0)
        self.assertIn("ℹ 2 atualizações disponíveis", output)
        self.assertIn("⚠ 1 atualização de segurança", output)
        self.assertNotIn("7 atualizações", output)
        self.assertNotIn("9 atualizações", output)
        self.assertIn("4 phasing, 3 kept back", output)
        self.assertEqual(self.updates_row(), (2, 1, 4, 3))

    def test_normal_updates_keep_the_current_alerting(self):
        updates = {
            "total": 5,
            "important": 0,
            "phased": 0,
            "kept_back": 0,
            "phased_packages": [],
            "kept_back_packages": [],
        }
        result, output = self.run_collection(updates=updates)
        self.assertEqual(result, 0)
        self.assertIn("ℹ 5 atualizações disponíveis", output)
        self.assertNotIn("phasing", output)
        self.assertNotIn("kept back", output)
        self.assertEqual(self.updates_row(), (5, 0, 0, 0))

    def test_apt_query_failure_is_not_reported_as_zero_updates(self):
        result, output = self.run_collection(updates_unavailable=True)
        self.assertEqual(result, 0)
        self.assertIn("não foi possível verificar", output)
        self.assertNotIn("sistema atualizado", output)
        self.assertNotIn("atualizações disponíveis", output)
        # Estado indeterminado preservado: NULL, nunca zero.
        self.assertEqual(self.updates_row(), (None, None, None, None))

    # ----------------------------------------------------------
    # D8 — /boot e /boot/efi não são essenciais
    # ----------------------------------------------------------

    def test_d8_boot_filesystems_are_not_essential(self):
        def disks_effect(path):
            if path in ("/boot", "/boot/efi"):
                raise subprocess.CalledProcessError(1, ["df", "-P", path])
            return disk_sample()

        result, output = self.run_collection(disks_effect=disks_effect)
        self.assertEqual(result, 0)
        status, details = self.last_row(["collection_status", "missing_components"])
        self.assertEqual(status, "ok")
        self.assertIsNone(json.loads(details).get("filesystem_root"))
        self.assertIn("/boot", output)

    # ----------------------------------------------------------
    # D9 — temperatura ausente permanece NULL
    # ----------------------------------------------------------

    def test_d9_absent_temperature_is_persisted_as_null(self):
        result, _ = self.run_collection(temperatures={"cpu": 41.0})
        self.assertEqual(result, 0)
        status, details, cpu_temp, nvme_temp = self.last_row([
            "collection_status", "missing_components", "cpu_temp", "nvme_temp",
        ])
        self.assertEqual(status, "ok")
        self.assertEqual(cpu_temp, 41.0)
        self.assertIsNone(nvme_temp)
        self.assertIsNone(details)


    def test_persist_backup_check_failure_does_not_interrupt_collection(self):
        stderr = io.StringIO()

        with patch.object(
            neo_health,
            "persist_system_backup_check",
            side_effect=sqlite3.OperationalError("disco cheio"),
        ):
            with contextlib.redirect_stderr(stderr):
                result, output = self.run_collection()

        self.assertEqual(result, 0)
        self.assertIn("backup do sistema", stderr.getvalue())
        (status,) = self.last_row(["collection_status"])
        self.assertEqual(status, "ok")

    def test_backup_verification_failure_is_recorded_as_unavailable(self):
        """Falha de collect_system_backup vira 'unavailable'; a coleta segue."""
        with patch.object(
            neo_health,
            "collect_system_backup",
            side_effect=RuntimeError("verificação explodiu"),
        ):
            result, output = self.run_collection()

        self.assertEqual(result, 0)

        with sqlite3.connect(self.db_path) as conn:
            rows = conn.execute(
                "SELECT status, reason FROM system_backup_checks"
            ).fetchall()

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], "unavailable")
        self.assertIn("verificação do backup falhou", rows[0][1])

    def test_essential_failure_after_backup_verification_still_records_it(self):
        """A verificação do backup roda ANTES da coleta essencial.

        Mesmo quando `get_memory` provoca uma exceção que interrompe a
        coleta, a verificação do backup já foi persistida em
        `system_backup_checks` (registro efetivo, não apenas a chamada).
        """
        backup = {
            "verification_id": "ver-e8-1",
            "timestamp": "2026-11-04T07:30:00",
            "status": "failed",
            "artifact": "neo-system-2026-11-04.tar.gz",
            "size_bytes": 123,
            "age_hours": 1.0,
            "gzip_ok": 1,
            "sha256_ok": 0,
            "sha256": "abc",
            "reason": "SHA-256 divergente",
        }

        with patch.object(
            neo_health, "collect_system_backup", return_value=backup
        ):
            with patch.object(
                neo_health, "get_memory", side_effect=RuntimeError("sem memória")
            ):
                with contextlib.redirect_stdout(io.StringIO()):
                    with self.assertRaises(RuntimeError):
                        neo_health.main(save=True, db_path=self.db_path)

        # A verificação foi PERSISTIDA apesar da falha da coleta essencial.
        with sqlite3.connect(self.db_path) as conn:
            rows = conn.execute(
                "SELECT verification_id, status FROM system_backup_checks"
            ).fetchall()

        self.assertEqual(rows, [("ver-e8-1", "failed")])


class MissingComponentsPresentationTests(unittest.TestCase):
    """A coleta parcial vira texto legível, sem JSON interno."""

    def test_single_component_preserves_reason(self):
        self.assertEqual(
            neo_health.describe_missing_components({
                "postgresql_volume": {
                    "status": "failed",
                    "reason": "consulta do volume indisponível",
                },
            }),
            [
                "  PostgreSQL volume: indisponível",
                "  Motivo: consulta do volume indisponível",
            ],
        )

    def test_multiple_components_show_each_reason(self):
        self.assertEqual(
            neo_health.describe_missing_components({
                "postgresql_volume": {
                    "status": "failed",
                    "reason": "consulta do volume indisponível",
                },
                "postgresql_memory": {
                    "status": "failed",
                    "reason": "docker stats indisponível",
                },
            }),
            [
                "  PostgreSQL volume: indisponível",
                "  Motivo: consulta do volume indisponível",
                "  PostgreSQL (memória): indisponível",
                "  Motivo: docker stats indisponível",
            ],
        )

    def test_unsupported_sensor_is_not_shown_as_failure(self):
        self.assertEqual(
            neo_health.describe_missing_components({
                "cpu_temp": {
                    "status": "unsupported",
                    "reason": "sensor ausente ou não suportado",
                },
            }),
            [
                "  CPU (temperatura): não suportado",
                "  Motivo: sensor ausente ou não suportado",
            ],
        )

    def test_absent_reason_invents_nothing(self):
        self.assertEqual(
            neo_health.describe_missing_components({
                "tailscale": {"status": "failed"},
            }),
            ["  Tailscale: indisponível"],
        )

    def test_unknown_component_keeps_readable_name(self):
        self.assertEqual(
            neo_health.describe_missing_components({
                "sensor_extra": {"status": "failed", "reason": "leitura inválida"},
            }),
            [
                "  Sensor extra: indisponível",
                "  Motivo: leitura inválida",
            ],
        )

    def test_rendered_lines_expose_no_json(self):
        text = "\n".join(neo_health.describe_missing_components({
            "docker": {"status": "failed", "reason": "daemon indisponível"},
            "ports": {"status": "failed", "reason": "ss indisponível ou saída inválida"},
        }))
        for proibido in ("{", "}", "status", "reason"):
            self.assertNotIn(proibido, text)


class PostgresqlVolumePrivilegeTests(unittest.TestCase):
    """Medir o volume físico exige root; falhas reais mantêm o diagnóstico."""

    PERMISSION_STDERR = (
        "du: cannot access '/var/lib/docker/volumes/tb-postgres-data/_data': "
        "Permission denied"
    )

    def collect(self, du_effect, access):
        """collect_docker() completo, com apenas o `du` interceptado."""

        def run_effect(command, **kwargs):
            if command[0] == "du":
                if isinstance(du_effect, Exception):
                    raise du_effect
                return du_effect
            if "pg_database_size" in " ".join(command):
                return SimpleNamespace(returncode=0, stdout="12345\n", stderr="")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with patch.object(neo_health, "docker_is_running", return_value=True), patch.object(
            neo_health, "get_container_info",
            side_effect=[("running", "healthy"), ("running", "healthy")],
        ), patch.object(
            neo_health, "get_container_memory", return_value=20.0
        ), patch.object(
            neo_health.subprocess, "run", side_effect=run_effect
        ), patch.object(
            neo_health.os, "access", return_value=access
        ):
            docker, available = neo_health.collect_docker()

        return docker, available

    def volume_entry(self, docker):
        return docker["missing_components"]["postgresql_volume"]

    def test_volume_without_privilege_reports_admin_requirement(self):
        docker, available = self.collect(
            SimpleNamespace(returncode=1, stdout="", stderr=self.PERMISSION_STDERR),
            access=False,
        )
        self.assertTrue(available)
        self.assertIsNone(docker["postgresql"]["volume_mb"])
        entry = self.volume_entry(docker)
        self.assertEqual(entry["status"], "failed")
        self.assertEqual(
            entry["reason"], "medição requer privilégios de administrador"
        )
        # Apresentação: mesma estrutura de coleta parcial, motivo específico.
        self.assertEqual(
            neo_health.describe_missing_components({"postgresql_volume": entry}),
            [
                "  PostgreSQL volume: indisponível",
                "  Motivo: medição requer privilégios de administrador",
            ],
        )

    def test_permission_message_in_portuguese_is_detected(self):
        stderr = (
            "du: não foi possível acessar "
            "'/var/lib/docker/volumes/tb-postgres-data/_data': Permissão negada"
        )
        docker, _ = self.collect(
            SimpleNamespace(returncode=1, stdout="", stderr=stderr), access=True,
        )
        self.assertEqual(
            self.volume_entry(docker)["reason"],
            "medição requer privilégios de administrador",
        )

    def test_real_volume_error_is_not_reported_as_privilege(self):
        docker, _ = self.collect(
            SimpleNamespace(
                returncode=1, stdout="",
                stderr="du: cannot access 'x': No such file or directory",
            ),
            access=True,
        )
        self.assertEqual(
            self.volume_entry(docker)["reason"], "consulta do volume indisponível"
        )

    def test_missing_du_tool_is_not_reported_as_privilege(self):
        docker, _ = self.collect(FileNotFoundError("du"), access=True)
        self.assertEqual(
            self.volume_entry(docker)["reason"], "consulta do volume indisponível"
        )

    def test_volume_measured_with_privilege_has_no_missing_entry(self):
        docker, _ = self.collect(
            SimpleNamespace(
                returncode=0, stdout="451\t/var/lib/docker/volumes/x/_data\n",
                stderr="",
            ),
            access=True,
        )
        self.assertEqual(docker["postgresql"]["volume_mb"], 451)
        self.assertNotIn("postgresql_volume", docker["missing_components"])

    def test_admin_requirement_keeps_collection_partial_reason(self):
        docker, _ = self.collect(
            SimpleNamespace(returncode=1, stdout="", stderr=self.PERMISSION_STDERR),
            access=False,
        )
        health = {
            "system": {
                "load": (0.1, 0.2, 0.3),
                "memory": {"used_mb": 100, "percent": 20},
            },
            "disks": {"/": {"percent": 10, "free": 900}},
            "missing_components": docker["missing_components"],
        }
        neo_health.get_collection_status(health)
        self.assertEqual(health["collection_status"], "partial")
        self.assertEqual(
            health["missing_components"]["postgresql_volume"]["reason"],
            "medição requer privilégios de administrador",
        )


class SystemBackupTests(unittest.TestCase):
    """Verificação independente do backup diário do sistema."""

    MEMBERS = neo_health.SYSTEM_BACKUP_REQUIRED_MEMBERS

    BACKUP_COLUMNS = (
        "backup_status",
        "backup_artifact",
        "backup_size_bytes",
        "backup_age_hours",
        "backup_gzip_ok",
        "backup_sha256_ok",
        "backup_sha256",
        "backup_reason",
    )

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.backup_dir = os.path.join(self.temp_dir.name, "neo-system")
        os.mkdir(self.backup_dir)

        self.db_path = os.path.join(self.temp_dir.name, "health.db")

        # No ambiente de teste o volume operacional não existe: o estado do
        # volume é declarado, e nenhum caminho real é acessado.
        mounted = patch.object(
            neo_health, "backup_volume_is_mounted", return_value=True,
        )
        mounted.start()
        self.addCleanup(mounted.stop)

    # ---------------------------------------------------------
    # Apoio
    # ---------------------------------------------------------

    def make_backup(self, members=None, name=None, mtime=None):
        """Cria um artefato .tar.gz real com os membros pedidos."""
        members = self.MEMBERS if members is None else members
        name = name or f"neo-system_{datetime.now():%Y-%m-%d}.tar.gz"
        path = os.path.join(self.backup_dir, name)

        with tarfile.open(path, "w:gz") as archive:
            for member in members:
                data = b"conteudo"
                info = tarfile.TarInfo(member)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))

        if mtime is not None:
            os.utime(path, (mtime, mtime))

        return path

    def make_raw_backup(self, entries, name=None):
        """Cria um artefato com membros de tipos explícitos no TAR."""
        name = name or f"neo-system_{datetime.now():%Y-%m-%d}.tar.gz"
        path = os.path.join(self.backup_dir, name)

        with tarfile.open(path, "w:gz") as archive:
            for entry in entries:
                info = tarfile.TarInfo(entry["name"])
                info.type = entry.get("type", tarfile.REGTYPE)

                if info.type in (tarfile.REGTYPE, tarfile.AREGTYPE):
                    data = b"conteudo"
                    info.size = len(data)
                    archive.addfile(info, io.BytesIO(data))
                else:
                    info.linkname = entry.get("linkname", "")
                    archive.addfile(info)

        return path

    def write_checksum(self, path, digest=None):
        """Escreve o .sha256 no formato do `sha256sum`."""
        if digest is None:
            with open(path, "rb") as handle:
                digest = hashlib.sha256(handle.read()).hexdigest()

        checksum = path + neo_health.SYSTEM_BACKUP_CHECKSUM_SUFFIX

        with open(checksum, "w", encoding="utf-8") as handle:
            handle.write(f"{digest}  {os.path.basename(path)}\n")

        return checksum

    def complete_backup(self, **kwargs):
        path = self.make_backup(**kwargs)
        self.write_checksum(path)
        return path

    def persisted_backup(self):
        with sqlite3.connect(self.db_path) as conn:
            return conn.execute(
                "SELECT backup_status, backup_artifact, backup_size_bytes, "
                "backup_age_hours, backup_gzip_ok, backup_sha256_ok, "
                "backup_sha256, backup_reason FROM health ORDER BY id DESC "
                "LIMIT 1"
            ).fetchone()


    # ---------------------------------------------------------
    # Backup válido
    # ---------------------------------------------------------

    def test_valid_backup_is_ok(self):
        path = self.complete_backup()
        backup = neo_health.collect_system_backup(self.backup_dir)

        self.assertEqual(backup["status"], "ok")
        self.assertEqual(backup["gzip_ok"], 1)
        self.assertEqual(backup["sha256_ok"], 1)
        self.assertEqual(backup["artifact"], os.path.basename(path))
        self.assertEqual(backup["size_bytes"], os.path.getsize(path))
        self.assertLess(backup["age_hours"], 1)
        self.assertIsNone(backup["reason"])

        with open(path, "rb") as handle:
            expected = hashlib.sha256(handle.read()).hexdigest()
        self.assertEqual(backup["sha256"], expected)

    def test_valid_backup_is_persisted(self):
        self.complete_backup()

        health = sample()
        health["system_backup"] = neo_health.collect_system_backup(
            self.backup_dir
        )

        self.assertEqual(
            neo_health.finalize_collection(health, True, self.db_path), 0
        )

        row = self.persisted_backup()

        self.assertEqual(row[0], "ok")
        self.assertTrue(row[1].startswith("neo-system_"))
        self.assertGreater(row[2], 0)
        self.assertLess(row[3], 1)
        self.assertEqual(row[4], 1)
        self.assertEqual(row[5], 1)
        self.assertEqual(len(row[6]), 64)
        self.assertIsNone(row[7])

    # ---------------------------------------------------------
    # Falhas de integridade
    # ---------------------------------------------------------

    def test_corrupted_gzip_fails(self):
        path = os.path.join(
            self.backup_dir, "neo-system_2026-10-30.tar.gz"
        )

        with open(path, "wb") as handle:
            handle.write(b"isto nao e um fluxo gzip valido")

        self.write_checksum(path)

        backup = neo_health.collect_system_backup(self.backup_dir)

        self.assertEqual(backup["status"], "failed")
        self.assertEqual(backup["gzip_ok"], 0)
        # Sem gzip válido a comparação não chega a ocorrer.
        self.assertIsNone(backup["sha256_ok"])
        self.assertIn("gzip", backup["reason"])

    def test_gzip_header_with_corrupted_deflate_stream_fails(self):
        """Cabeçalho gzip válido e corpo deflate corrompido: zlib.error."""
        path = os.path.join(
            self.backup_dir, "neo-system_2026-10-30.tar.gz"
        )

        with open(path, "wb") as handle:
            handle.write(
                b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03"
                + b"\xff" * 10
            )

        self.write_checksum(path)

        # A exceção precisa ser contida aqui, não tratada como
        # indisponibilidade pela camada de cima.
        self.assertFalse(neo_health.gzip_integrity_ok(path))

        backup = neo_health.collect_system_backup(self.backup_dir)

        self.assertEqual(backup["status"], "failed")
        self.assertEqual(backup["gzip_ok"], 0)
        self.assertIn("gzip", backup["reason"])

    def test_divergent_sha256_fails(self):
        path = self.complete_backup()
        self.write_checksum(path, digest="0" * 64)

        backup = neo_health.collect_system_backup(self.backup_dir)

        self.assertEqual(backup["status"], "failed")
        self.assertEqual(backup["gzip_ok"], 1)
        self.assertEqual(backup["sha256_ok"], 0)
        self.assertIn("SHA-256", backup["reason"])

    def test_absent_checksum_is_unavailable_with_null_sha256(self):
        self.make_backup()

        backup = neo_health.collect_system_backup(self.backup_dir)

        # Não houve comparação: NULL, nunca 0 e nunca 1.
        self.assertEqual(backup["status"], "unavailable")
        self.assertEqual(backup["gzip_ok"], 1)
        self.assertIsNone(backup["sha256_ok"])
        self.assertEqual(len(backup["sha256"]), 64)
        self.assertIn("SHA-256", backup["reason"])

    def test_checksum_name_matching_artifact_is_ok(self):
        path = self.complete_backup(name="neo-system_2026-10-30.tar.gz")

        parsed = neo_health.read_checksum_file(
            path + neo_health.SYSTEM_BACKUP_CHECKSUM_SUFFIX
        )

        self.assertIsNotNone(parsed)
        self.assertEqual(parsed[1], "neo-system_2026-10-30.tar.gz")

        backup = neo_health.collect_system_backup(self.backup_dir)

        self.assertEqual(backup["status"], "ok")
        self.assertEqual(backup["sha256_ok"], 1)

    def test_checksum_referring_another_file_fails(self):
        """Hash correto, mas o checksum nomeia outro arquivo: divergência."""
        path = self.complete_backup(name="neo-system_2026-10-30.tar.gz")

        with open(path, "rb") as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()

        checksum = path + neo_health.SYSTEM_BACKUP_CHECKSUM_SUFFIX

        with open(checksum, "w", encoding="utf-8") as handle:
            handle.write(f"{digest}  neo-system_2026-10-29.tar.gz\n")

        backup = neo_health.collect_system_backup(self.backup_dir)

        self.assertEqual(backup["status"], "failed")
        self.assertEqual(backup["gzip_ok"], 1)
        # A comparação foi feita e não corresponde: 0, nunca NULL.
        self.assertEqual(backup["sha256_ok"], 0)
        # A categoria da falha é preservada; o nome do outro arquivo não
        # é exposto na mensagem sanitizada.
        self.assertEqual(backup["reason"], "checksum refere outro arquivo")
        self.assertNotIn("neo-system_2026-10-29.tar.gz", backup["reason"])

    def test_missing_essential_member_fails(self):
        path = self.complete_backup(
            members=("opt/neo-health/health.db", "etc/fstab"),
        )

        backup = neo_health.collect_system_backup(self.backup_dir)

        self.assertEqual(backup["status"], "failed")
        self.assertEqual(backup["gzip_ok"], 1)
        self.assertEqual(backup["sha256_ok"], 1)
        # Só o último segmento de cada membro essencial: identifica o
        # componente ausente sem expor a árvore de diretórios do TAR.
        self.assertIn("docker-compose.yml", backup["reason"])
        self.assertIn("notification_state.db", backup["reason"])
        self.assertNotIn("home/jc/thingsboard", backup["reason"])
        self.assertNotIn("opt/neo-analysis", backup["reason"])
        self.assertTrue(os.path.isfile(path))

    def test_backup_without_mailtrack_database_fails(self):
        """Sem o banco do MailTrack o conteúdo essencial está incompleto."""
        members = tuple(
            member
            for member in self.MEMBERS
            if member != "var/lib/mailtrack/db/mailtrack.sqlite3"
        )

        self.complete_backup(members=members)

        backup = neo_health.collect_system_backup(self.backup_dir)

        self.assertEqual(backup["status"], "failed")
        self.assertEqual(backup["gzip_ok"], 1)
        self.assertEqual(backup["sha256_ok"], 1)
        self.assertIn("mailtrack.sqlite3", backup["reason"])
        # A mensagem identifica o componente sem expor a árvore.
        self.assertNotIn("var/lib/mailtrack", backup["reason"])

    def test_reason_keeps_every_missing_member_name(self):
        """Com todos os membros ausentes, nenhum nome é truncado."""
        self.complete_backup(members=())

        backup = neo_health.collect_system_backup(self.backup_dir)

        self.assertEqual(backup["status"], "failed")

        for member in self.MEMBERS:
            self.assertIn(
                neo_health.backup_path_basename(member), backup["reason"]
            )

        self.assertNotIn("…", backup["reason"])
        self.assertLessEqual(
            len(backup["reason"]), neo_health.MAX_BACKUP_REASON_LENGTH
        )

    def test_prefixed_members_are_accepted(self):
        path = self.complete_backup(
            members=tuple(f"./{member}" for member in self.MEMBERS),
        )

        backup = neo_health.collect_system_backup(self.backup_dir)

        self.assertEqual(backup["status"], "ok")
        self.assertTrue(os.path.isfile(path))


    def test_essential_member_as_directory_is_not_accepted(self):
        target = "opt/neo-health/health.db"

        entries = [
            {"name": member}
            for member in self.MEMBERS
            if member != target
        ]
        entries.append({"name": target + "/", "type": tarfile.DIRTYPE})

        path = self.make_raw_backup(entries)
        self.write_checksum(path)

        backup = neo_health.collect_system_backup(self.backup_dir)

        self.assertEqual(backup["status"], "failed")
        self.assertEqual(backup["gzip_ok"], 1)
        self.assertEqual(backup["sha256_ok"], 1)
        self.assertIn("health.db", backup["reason"])
        self.assertNotIn(target, backup["reason"])

    def test_essential_member_as_symlink_is_not_accepted(self):
        target = "home/jc/thingsboard/docker-compose.yml"

        entries = [
            {"name": member}
            for member in self.MEMBERS
            if member != target
        ]
        entries.append({
            "name": target,
            "type": tarfile.SYMTYPE,
            "linkname": "/etc/passwd",
        })

        path = self.make_raw_backup(entries)
        self.write_checksum(path)

        backup = neo_health.collect_system_backup(self.backup_dir)

        self.assertEqual(backup["status"], "failed")
        self.assertEqual(backup["gzip_ok"], 1)
        self.assertEqual(backup["sha256_ok"], 1)
        self.assertIn("docker-compose.yml", backup["reason"])
        self.assertNotIn(target, backup["reason"])

    # ---------------------------------------------------------
    # Ausência e indisponibilidade
    # ---------------------------------------------------------

    def test_absent_backup_is_missing(self):
        backup = neo_health.collect_system_backup(self.backup_dir)

        self.assertEqual(backup["status"], "missing")
        self.assertIsNone(backup["artifact"])
        self.assertIsNone(backup["gzip_ok"])
        self.assertIn("nenhum", backup["reason"])

    def test_backup_older_than_six_hours_is_missing(self):
        path = self.complete_backup()
        old = time.time() - (neo_health.BACKUP_MAX_AGE_HOURS + 1) * 3600
        os.utime(path, (old, old))

        backup = neo_health.collect_system_backup(self.backup_dir)

        self.assertEqual(backup["status"], "missing")
        self.assertGreater(
            backup["age_hours"], neo_health.BACKUP_MAX_AGE_HOURS
        )
        self.assertIsNone(backup["gzip_ok"])

    def test_absent_directory_on_mounted_volume_is_missing(self):
        """Volume montado e diretório ainda inexistente: ausência, não falha."""
        backup = neo_health.collect_system_backup(
            os.path.join(self.temp_dir.name, "inexistente")
        )

        self.assertEqual(backup["status"], "missing")
        self.assertIsNone(backup["artifact"])
        self.assertIsNone(backup["gzip_ok"])
        self.assertIn("ausente", backup["reason"])

    def test_absent_directory_on_unmounted_volume_stays_unavailable(self):
        """Sem o volume, nada se afirma: a classificação é indisponibilidade."""
        with patch.object(
            neo_health, "backup_volume_is_mounted", return_value=False
        ):
            backup = neo_health.collect_system_backup(
                os.path.join(self.temp_dir.name, "inexistente")
            )

        self.assertEqual(backup["status"], "unavailable")
        self.assertIn("montado", backup["reason"])

    def test_inaccessible_directory_is_unavailable(self):
        """Diretório existente, mas ilegível: indisponibilidade, não ausência."""
        self.assertTrue(os.path.isdir(self.backup_dir))

        with patch.object(
            neo_health.os, "listdir", side_effect=PermissionError("negado")
        ):
            backup = neo_health.collect_system_backup(self.backup_dir)

        self.assertEqual(backup["status"], "unavailable")
        self.assertIn("inacessível", backup["reason"])
        # B2: o caminho absoluto do diretório não é exposto.
        self.assertEqual(backup["reason"], "diretório de backup inacessível")
        self.assertNotIn(self.backup_dir, backup["reason"])
        self.assertNotIn("/", backup["reason"])

    def test_unmounted_volume_is_unavailable(self):
        self.complete_backup()

        with patch.object(
            neo_health, "backup_volume_is_mounted", return_value=False
        ):
            backup = neo_health.collect_system_backup(self.backup_dir)

        self.assertEqual(backup["status"], "unavailable")
        self.assertIn("montado", backup["reason"])

    # ---------------------------------------------------------
    # Seleção do artefato
    # ---------------------------------------------------------

    def test_checksum_file_is_never_the_artifact(self):
        path = self.complete_backup()

        backups = neo_health.get_system_backups(self.backup_dir)

        self.assertEqual(backups["count"], 1)
        self.assertTrue(backups["latest"].endswith(".tar.gz"))
        self.assertEqual(backups["latest"], path)

    def test_latest_artifact_is_chosen(self):
        self.complete_backup(
            name="neo-system_2026-10-29.tar.gz",
            mtime=time.time() - 3 * 3600,
        )
        newer = self.complete_backup(name="neo-system_2026-10-30.tar.gz")

        backup = neo_health.collect_system_backup(self.backup_dir)

        self.assertEqual(backup["status"], "ok")
        self.assertEqual(backup["artifact"], os.path.basename(newer))


    # ---------------------------------------------------------
    # Migração do schema
    # ---------------------------------------------------------

    def test_legacy_database_receives_new_columns(self):
        # Schema de produção imediatamente anterior a esta mudança: todas
        # as colunas exceto as oito do backup do sistema.
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """CREATE TABLE health (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    load_1m REAL, load_5m REAL, load_15m REAL,
                    memory_used_mb INTEGER, memory_percent REAL,
                    cpu_temp REAL, nvme_temp REAL,
                    root_used_percent REAL, root_free_bytes INTEGER,
                    updates_available INTEGER,
                    tb_memory_mb REAL, pg_memory_mb REAL,
                    tb_database_mb REAL, pg_volume_mb REAL,
                    collection_status TEXT NOT NULL DEFAULT 'ok',
                    missing_components TEXT,
                    updates_important INTEGER
                )"""
            )
            conn.execute(
                "INSERT INTO health (timestamp, load_1m) "
                "VALUES ('2026-09-01T00:00:00', 0.5)"
            )

        self.complete_backup()

        health = sample()
        health["system_backup"] = neo_health.collect_system_backup(
            self.backup_dir
        )

        self.assertEqual(
            neo_health.finalize_collection(health, True, self.db_path), 0
        )

        placeholders = ", ".join(self.BACKUP_COLUMNS)

        with sqlite3.connect(self.db_path) as conn:
            columns = {
                row[1] for row in conn.execute("PRAGMA table_info(health)")
            }
            legacy = conn.execute(
                f"SELECT {placeholders} FROM health WHERE id = 1"
            ).fetchone()
            count = conn.execute("SELECT COUNT(*) FROM health").fetchone()[0]

        for name in self.BACKUP_COLUMNS:
            self.assertIn(name, columns)

        # O registro existente é preservado e permanece "não verificado".
        self.assertEqual(legacy, (None,) * len(self.BACKUP_COLUMNS))
        self.assertEqual(count, 2)

    def test_migration_is_idempotent(self):
        self.complete_backup()

        for _ in range(3):
            health = sample()
            health["system_backup"] = neo_health.collect_system_backup(
                self.backup_dir
            )
            self.assertEqual(
                neo_health.finalize_collection(health, True, self.db_path),
                0,
            )

        with sqlite3.connect(self.db_path) as conn:
            columns = [
                row[1] for row in conn.execute("PRAGMA table_info(health)")
            ]
            count = conn.execute("SELECT COUNT(*) FROM health").fetchone()[0]

        for name in self.BACKUP_COLUMNS:
            self.assertEqual(columns.count(name), 1)

        self.assertEqual(count, 3)

    # ---------------------------------------------------------
    # A coleta não depende do backup
    # ---------------------------------------------------------

    def test_backup_failure_does_not_interrupt_collection(self):
        # Diretório vazio: o backup está ausente.
        backup = neo_health.collect_system_backup(self.backup_dir)
        self.assertEqual(backup["status"], "missing")

        health = sample()
        health["system_backup"] = backup

        self.assertEqual(
            neo_health.finalize_collection(health, True, self.db_path), 0
        )

        with sqlite3.connect(self.db_path) as conn:
            status, missing, backup_status = conn.execute(
                "SELECT collection_status, missing_components, backup_status "
                "FROM health"
            ).fetchone()

        self.assertEqual(status, "ok")
        self.assertIsNone(missing)
        self.assertEqual(backup_status, "missing")

    def test_backup_state_does_not_change_collection_semantics(self):
        component = {"ports": {"status": "failed", "reason": "ss indisponível"}}

        health = sample("partial", component)
        health["system_backup"] = neo_health.collect_system_backup(
            self.backup_dir
        )

        self.assertEqual(
            neo_health.finalize_collection(health, True, self.db_path), 0
        )

        # O estado parcial vem do componente de coleta, nunca do backup.
        self.assertEqual(health["collection_status"], "partial")
        self.assertNotIn("backup", health["missing_components"])
        self.assertNotIn("system_backup", health["missing_components"])

        with sqlite3.connect(self.db_path) as conn:
            status, missing = conn.execute(
                "SELECT collection_status, missing_components FROM health"
            ).fetchone()

        self.assertEqual(status, "partial")
        self.assertEqual(json.loads(missing), component)

    def test_collection_without_backup_information_stays_null(self):
        health = sample()
        self.assertEqual(
            neo_health.finalize_collection(health, True, self.db_path), 0
        )

        self.assertEqual(self.persisted_backup(), (None,) * 8)


class BackupReasonSanitizationTests(unittest.TestCase):
    """B2 — os motivos de backup não expõem caminhos internos."""

    def test_absolute_unix_path_is_reduced_to_its_last_segment(self):
        self.assertEqual(
            neo_health.sanitize_backup_reason(
                "diretório de backup inacessível: /mnt/neo-backup/neo-system"
            ),
            "diretório de backup inacessível: neo-system",
        )

    def test_absolute_windows_path_is_reduced_to_its_last_segment(self):
        self.assertEqual(
            neo_health.sanitize_backup_reason(
                r"artefato ausente: C:\Users\jc\backup\neo-system.tar.gz"
            ),
            "artefato ausente: neo-system.tar.gz",
        )

    def test_unc_path_is_reduced_to_its_last_segment(self):
        self.assertEqual(
            neo_health.sanitize_backup_reason(
                r"\\servidor\share\neo-system.tar.gz"
            ),
            "neo-system.tar.gz",
        )

    def test_tar_member_paths_keep_only_the_component_name(self):
        self.assertEqual(
            neo_health.sanitize_backup_reason(
                "conteúdo essencial ausente: opt/neo-health/health.db, "
                "opt/neo-analysis/notification_state.db"
            ),
            "conteúdo essencial ausente: health.db, notification_state.db",
        )

    def test_neutral_reasons_are_preserved(self):
        for reason in (
            "SHA-256 divergente",
            "backup corrompido (gzip)",
            "backup corrompido (tar)",
            "volume de backup não está montado",
            "checksum refere outro arquivo",
            "backup mais recente há 27h",
            "diretório de backup ausente",
            "nenhum backup encontrado",
        ):
            self.assertEqual(
                neo_health.sanitize_backup_reason(reason), reason
            )

    def test_parenthesised_slash_is_not_destroyed(self):
        self.assertEqual(
            neo_health.sanitize_backup_reason("backup corrompido (gzip/tar)"),
            "backup corrompido (gzip/tar)",
        )

    def test_absent_optional_reason_is_none(self):
        self.assertIsNone(neo_health.sanitize_backup_reason(None))
        self.assertIsNone(neo_health.sanitize_backup_reason("   "))

    def test_whitespace_is_collapsed_and_length_is_limited(self):
        self.assertEqual(
            neo_health.sanitize_backup_reason("  SHA-256 \n divergente  "),
            "SHA-256 divergente",
        )

        long = "x" * (neo_health.MAX_BACKUP_REASON_LENGTH + 50)
        self.assertEqual(
            len(neo_health.sanitize_backup_reason(long)),
            neo_health.MAX_BACKUP_REASON_LENGTH + 1,
        )

    def test_backup_path_basename_handles_both_separators(self):
        self.assertEqual(
            neo_health.backup_path_basename("/mnt/neo-backup/neo-system"),
            "neo-system",
        )
        self.assertEqual(
            neo_health.backup_path_basename(r"C:\Users\jc\backup\x.tar.gz"),
            "x.tar.gz",
        )
        self.assertEqual(neo_health.backup_path_basename(""), "")

    def test_unix_path_with_spaced_directory_keeps_only_the_last_segment(self):
        self.assertEqual(
            neo_health.sanitize_backup_reason(
                "/mnt/backup externo/arquivo.tar.gz"
            ),
            "arquivo.tar.gz",
        )

    def test_unix_path_with_spaced_intermediate_directory(self):
        self.assertEqual(
            neo_health.sanitize_backup_reason(
                "/media/backup Neo/neo-system/arquivo.tar.gz"
            ),
            "arquivo.tar.gz",
        )

    def test_windows_path_with_accented_spaced_directory(self):
        self.assertEqual(
            neo_health.sanitize_backup_reason(
                r"C:\Users\João Campos\backup\arquivo.tar.gz"
            ),
            "arquivo.tar.gz",
        )

    def test_consecutive_spaces_in_directory_name_are_handled(self):
        self.assertEqual(
            neo_health.sanitize_backup_reason(
                "/mnt/backup  externo/arquivo.tar.gz"
            ),
            "arquivo.tar.gz",
        )

    def test_space_in_first_directory_after_absolute_prefix(self):
        self.assertEqual(
            neo_health.sanitize_backup_reason(
                "/backup externo/arquivo.tar.gz"
            ),
            "arquivo.tar.gz",
        )

    def test_spaced_unc_path_keeps_only_the_last_segment(self):
        self.assertEqual(
            neo_health.sanitize_backup_reason(
                r"\\servidor\share Neo\arquivo.tar.gz"
            ),
            "arquivo.tar.gz",
        )

    def test_spaced_path_preserves_leading_prose(self):
        self.assertEqual(
            neo_health.sanitize_backup_reason(
                "diretório de backup inacessível: "
                "/mnt/backup externo/arquivo.tar.gz"
            ),
            "diretório de backup inacessível: arquivo.tar.gz",
        )

    def test_spaced_path_preserves_trailing_prose(self):
        self.assertEqual(
            neo_health.sanitize_backup_reason(
                "falha ao ler /mnt/a b/c.tar.gz: permissão negada"
            ),
            "falha ao ler c.tar.gz: permissão negada",
        )

    def test_relative_member_with_spaced_directory_keeps_the_component(self):
        self.assertEqual(
            neo_health.sanitize_backup_reason(
                "conteúdo essencial ausente: opt/backup antigo/health.db"
            ),
            "conteúdo essencial ausente: health.db",
        )

    def test_spaced_path_does_not_destroy_parenthesised_phrase(self):
        self.assertEqual(
            neo_health.sanitize_backup_reason(
                "backup corrompido (gzip/tar) em /mnt/a b/c.tar.gz"
            ),
            "backup corrompido (gzip/tar) em c.tar.gz",
        )

    def test_slash_expression_e_ou_is_preserved(self):
        self.assertEqual(
            neo_health.sanitize_backup_reason(
                "falha em e/ou durante a verificação"
            ),
            "falha em e/ou durante a verificação",
        )

    def test_slash_expression_tcp_ip_is_preserved(self):
        self.assertEqual(
            neo_health.sanitize_backup_reason(
                "protocolo TCP/IP indisponível"
            ),
            "protocolo TCP/IP indisponível",
        )

    def test_slash_expression_entrada_saida_is_preserved(self):
        self.assertEqual(
            neo_health.sanitize_backup_reason("entrada/saída inválida"),
            "entrada/saída inválida",
        )

    def test_slash_expression_leitura_escrita_is_preserved(self):
        self.assertEqual(
            neo_health.sanitize_backup_reason(
                "leitura/escrita não disponível"
            ),
            "leitura/escrita não disponível",
        )

    def test_numeric_slash_expression_is_preserved(self):
        self.assertEqual(
            neo_health.sanitize_backup_reason(
                "protocolo HTTP/1.1 indisponível"
            ),
            "protocolo HTTP/1.1 indisponível",
        )

    def test_two_segment_relative_path_with_extension_is_recognized(self):
        self.assertEqual(
            neo_health.sanitize_backup_reason("backup/arquivo.tar.gz"),
            "arquivo.tar.gz",
        )

    def test_relative_path_under_known_root_without_extension(self):
        self.assertEqual(
            neo_health.sanitize_backup_reason("etc/fstab"), "fstab"
        )

    def test_relative_path_with_three_segments_is_recognized(self):
        self.assertEqual(
            neo_health.sanitize_backup_reason("custom/dir/neo.conf"),
            "neo.conf",
        )


class SystemBackupChecksPersistenceTests(unittest.TestCase):
    """M2 — persistência independente e fonte canônica das verificações."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.db_path = os.path.join(self.temp_dir.name, "health.db")

        # Sem o volume montado, a verificação é 'unavailable' e nenhum
        # caminho real é acessado.
        mounted = patch.object(
            neo_health, "backup_volume_is_mounted", return_value=False,
        )
        mounted.start()
        self.addCleanup(mounted.stop)

    # ---------------------------------------------------------
    # Apoio
    # ---------------------------------------------------------

    def checks(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            try:
                rows = conn.execute(
                    "SELECT * FROM system_backup_checks ORDER BY id"
                ).fetchall()
            except sqlite3.OperationalError:
                return []
        return [dict(row) for row in rows]

    def orphans(self):
        """Referências de `system_backup_checks` sem coleta em `health`."""

        with sqlite3.connect(self.db_path) as conn:
            try:
                return conn.execute(
                    "SELECT COUNT(*) FROM system_backup_checks "
                    "WHERE health_id IS NOT NULL "
                    "AND health_id NOT IN (SELECT id FROM health)"
                ).fetchone()[0]
            except sqlite3.OperationalError:
                return 0

    def verify(self, **overrides):
        """Resultado de verificação controlado (volume não montado)."""
        backup = neo_health.collect_system_backup(
            os.path.join(self.temp_dir.name, "inexistente")
        )
        backup.update(overrides)
        return backup

    def create_legacy_health(self, rows):
        """Banco legado com as colunas de backup e as linhas informadas."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """CREATE TABLE health (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    backup_status TEXT, backup_artifact TEXT,
                    backup_size_bytes INTEGER, backup_age_hours REAL,
                    backup_gzip_ok INTEGER, backup_sha256_ok INTEGER,
                    backup_sha256 TEXT, backup_reason TEXT
                )"""
            )
            for row in rows:
                columns = ", ".join(row)
                placeholders = ", ".join(f":{name}" for name in row)
                conn.execute(
                    f"INSERT INTO health ({columns}) VALUES ({placeholders})",
                    row,
                )

    # ---------------------------------------------------------
    # Tabela e idempotência
    # ---------------------------------------------------------

    def test_table_creation_is_idempotent(self):
        with sqlite3.connect(self.db_path) as conn:
            neo_health.initialize_health_schema(conn)
            neo_health.initialize_health_schema(conn)
            columns = {
                row[1]
                for row in conn.execute(
                    "PRAGMA table_info(system_backup_checks)"
                )
            }

        self.assertEqual(
            columns,
            {
                "id", "verification_id", "timestamp", "status", "artifact",
                "size_bytes", "age_hours", "gzip_ok", "sha256_ok", "sha256",
                "reason", "health_id",
            },
        )

    def test_repeated_persistence_with_same_id_does_not_duplicate(self):
        backup = self.verify(status="ok")

        for _ in range(3):
            neo_health.persist_system_backup_check(
                backup, db_path=self.db_path
            )

        rows = self.checks()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["verification_id"], backup["verification_id"])

    def test_two_legitimate_checks_of_the_same_artifact_are_distinct(self):
        first = self.verify(status="ok", artifact="neo-system_20261101.tar.gz")
        second = self.verify(status="ok", artifact="neo-system_20261101.tar.gz")

        neo_health.persist_system_backup_check(first, db_path=self.db_path)
        neo_health.persist_system_backup_check(second, db_path=self.db_path)

        rows = self.checks()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["artifact"], rows[1]["artifact"])
        self.assertNotEqual(
            rows[0]["verification_id"], rows[1]["verification_id"]
        )

    # ---------------------------------------------------------
    # Integridade referencial (E3)
    # ---------------------------------------------------------

    def test_existing_health_id_is_linked(self):
        backup = self.verify(status="ok")

        with sqlite3.connect(self.db_path) as conn:
            neo_health.initialize_health_schema(conn)
            cursor = conn.execute(
                "INSERT INTO health (timestamp) VALUES ('2026-11-01T07:30:00')"
            )
            health_id = cursor.lastrowid

        neo_health.persist_system_backup_check(
            backup, health_id=health_id, db_path=self.db_path,
        )

        rows = self.checks()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["health_id"], health_id)
        self.assertEqual(self.orphans(), 0)

    def test_nonexistent_health_id_is_not_linked(self):
        """Referência inexistente não vira órfã: a verificação é preservada."""

        backup = self.verify(status="ok")

        neo_health.persist_system_backup_check(
            backup, health_id=999999, db_path=self.db_path,
        )

        rows = self.checks()
        self.assertEqual(len(rows), 1)
        self.assertIsNone(rows[0]["health_id"])
        self.assertEqual(self.orphans(), 0)

    def test_invalid_link_does_not_erase_an_existing_valid_link(self):
        backup = self.verify(status="ok")

        with sqlite3.connect(self.db_path) as conn:
            neo_health.initialize_health_schema(conn)
            cursor = conn.execute(
                "INSERT INTO health (timestamp) VALUES ('2026-11-01T07:30:00')"
            )
            health_id = cursor.lastrowid

        neo_health.persist_system_backup_check(
            backup, health_id=health_id, db_path=self.db_path,
        )
        neo_health.persist_system_backup_check(
            backup, health_id=999999, db_path=self.db_path,
        )

        rows = self.checks()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["health_id"], health_id)
        self.assertEqual(self.orphans(), 0)

    def test_no_orphans_after_normal_persistence(self):
        for index in range(3):
            neo_health.persist_system_backup_check(
                self.verify(status="ok", artifact=f"neo-system_{index}.tar.gz"),
                db_path=self.db_path,
            )

        self.assertEqual(self.orphans(), 0)

    # ---------------------------------------------------------
    # Associação com a coleta
    # ---------------------------------------------------------

    def test_successful_collection_links_the_check(self):
        backup = self.verify(status="ok")
        neo_health.persist_system_backup_check(backup, db_path=self.db_path)

        health = sample()
        health["system_backup"] = backup

        self.assertEqual(
            neo_health.finalize_collection(health, True, self.db_path), 0
        )

        rows = self.checks()
        self.assertEqual(len(rows), 1)

        with sqlite3.connect(self.db_path) as conn:
            health_id = conn.execute(
                "SELECT id FROM health ORDER BY id DESC LIMIT 1"
            ).fetchone()[0]

        self.assertEqual(rows[0]["health_id"], health_id)

    def test_essential_failure_keeps_the_check_without_health_link(self):
        backup = self.verify(status="failed", reason="SHA-256 divergente")
        neo_health.persist_system_backup_check(backup, db_path=self.db_path)

        health = sample()
        health["system_backup"] = backup
        health["system"]["load"] = None

        with self.assertRaises(RuntimeError):
            neo_health.finalize_collection(health, True, self.db_path)

        rows = self.checks()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "failed")
        self.assertEqual(rows[0]["reason"], "SHA-256 divergente")
        self.assertIsNone(rows[0]["health_id"])

    def test_save_health_creates_the_check_without_independent_persist(self):
        backup = self.verify(status="missing", reason="nenhum backup encontrado")

        health = sample()
        health["system_backup"] = backup

        self.assertEqual(
            neo_health.finalize_collection(health, True, self.db_path), 0
        )

        rows = self.checks()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "missing")
        self.assertIsNotNone(rows[0]["health_id"])

    # ---------------------------------------------------------
    # Migração do histórico
    # ---------------------------------------------------------

    def test_legacy_history_is_migrated_preserving_metadata(self):
        self.create_legacy_health([
            {
                "timestamp": "2026-10-30T07:30:00",
                "backup_status": "failed",
                "backup_reason": "SHA-256 divergente",
                "backup_artifact": "neo-system_20261030.tar.gz",
                "backup_size_bytes": 1234,
                "backup_gzip_ok": 1,
                "backup_sha256_ok": 0,
            },
            {"timestamp": "2026-10-31T07:30:00", "backup_status": None},
            {
                "timestamp": "2026-11-01T07:30:00",
                "backup_status": "ok",
                "backup_artifact": "neo-system_20261101.tar.gz",
            },
        ])

        with sqlite3.connect(self.db_path) as conn:
            neo_health.initialize_health_schema(conn)

        rows = self.checks()
        self.assertEqual([row["status"] for row in rows], ["failed", "ok"])
        self.assertEqual([row["health_id"] for row in rows], [1, 3])
        self.assertEqual(rows[0]["verification_id"], "legacy-1")
        self.assertEqual(rows[0]["reason"], "SHA-256 divergente")
        self.assertEqual(rows[0]["artifact"], "neo-system_20261030.tar.gz")
        self.assertEqual(rows[0]["size_bytes"], 1234)
        self.assertEqual(rows[1]["verification_id"], "legacy-3")

    def test_migration_is_idempotent_and_keeps_health_untouched(self):
        self.create_legacy_health([
            {"timestamp": "2026-10-30T07:30:00", "backup_status": "ok"},
            {"timestamp": "2026-10-31T07:30:00", "backup_status": None},
        ])

        with sqlite3.connect(self.db_path) as conn:
            neo_health.initialize_health_schema(conn)
            neo_health.initialize_health_schema(conn)
            health_rows = conn.execute(
                "SELECT id, backup_status FROM health ORDER BY id"
            ).fetchall()

        self.assertEqual(len(self.checks()), 1)
        self.assertEqual(health_rows, [(1, "ok"), (2, None)])

    def test_legacy_database_without_backup_columns_migrates_nothing(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "CREATE TABLE health ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "timestamp TEXT NOT NULL)"
            )
            conn.execute(
                "INSERT INTO health (timestamp) VALUES ('2026-10-30T07:30:00')"
            )
            neo_health.initialize_health_schema(conn)

        self.assertEqual(self.checks(), [])

    def test_migration_does_not_duplicate_a_linked_check(self):
        """Coleta já coberta pela fonte canônica não gera registro legado."""

        backup = self.verify(status="ok")

        health = sample()
        health["system_backup"] = backup
        self.assertEqual(
            neo_health.finalize_collection(health, True, self.db_path), 0
        )

        # Reexecuta a inicialização (e a migração) várias vezes: a coleta
        # com verificação vinculada nunca vira um registro 'legacy-<id>'.
        for _ in range(3):
            with sqlite3.connect(self.db_path) as conn:
                neo_health.initialize_health_schema(conn)

        rows = self.checks()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["verification_id"], backup["verification_id"])
        self.assertEqual(
            [row["verification_id"] for row in rows],
            [backup["verification_id"]],
        )


class SystemBackupVerificationIdentityTests(unittest.TestCase):
    """E1 — identidade da verificação: uma execução, um identificador.

    `verification_id` identifica a EXECUÇÃO individual da verificação de
    backup. Deve vir exclusivamente de new_verification_id(), ser gerado
    uma única vez por execução e ser reusado em todas as persistências
    daquela mesma execução.
    """

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.db_path = os.path.join(self.temp_dir.name, "health.db")

        # Volume não montado: a verificação é 'unavailable' e nenhum
        # caminho real do sistema é acessado.
        mounted = patch.object(
            neo_health, "backup_volume_is_mounted", return_value=False,
        )
        mounted.start()
        self.addCleanup(mounted.stop)

    # ---------------------------------------------------------
    # Apoio
    # ---------------------------------------------------------

    def collect(self):
        return neo_health.collect_system_backup(
            os.path.join(self.temp_dir.name, "inexistente")
        )

    def checks(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            try:
                rows = conn.execute(
                    "SELECT * FROM system_backup_checks ORDER BY id"
                ).fetchall()
            except sqlite3.OperationalError:
                return []
        return [dict(row) for row in rows]

    # ---------------------------------------------------------
    # Origem e unicidade da geração
    # ---------------------------------------------------------

    def test_collect_uses_new_verification_id(self):
        sentinel = "e1-sentinel-id"

        with patch.object(
            neo_health, "new_verification_id", return_value=sentinel
        ):
            backup = self.collect()

        self.assertEqual(backup["verification_id"], sentinel)

    def test_generator_is_called_exactly_once_per_execution(self):
        with patch.object(
            neo_health,
            "new_verification_id",
            wraps=neo_health.new_verification_id,
        ) as generator:
            self.collect()

        self.assertEqual(generator.call_count, 1)

    def test_two_executions_produce_different_ids(self):
        with patch.object(
            neo_health,
            "new_verification_id",
            wraps=neo_health.new_verification_id,
        ) as generator:
            first = self.collect()
            second = self.collect()

        self.assertEqual(generator.call_count, 2)
        self.assertNotEqual(
            first["verification_id"], second["verification_id"]
        )

        neo_health.persist_system_backup_check(first, db_path=self.db_path)
        neo_health.persist_system_backup_check(second, db_path=self.db_path)

        rows = self.checks()
        self.assertEqual(len(rows), 2)
        self.assertEqual(
            sorted(row["verification_id"] for row in rows),
            sorted([first["verification_id"], second["verification_id"]]),
        )

    # ---------------------------------------------------------
    # Reuso e idempotência
    # ---------------------------------------------------------

    def test_same_id_is_reused_across_persistences_of_one_execution(self):
        backup = self.collect()

        # Persistência independente e, em seguida, a persistência
        # vinculada à coleta: ambas referem-se à MESMA execução e devem
        # convergir para um único registro.
        neo_health.persist_system_backup_check(backup, db_path=self.db_path)

        health = sample()
        health["system_backup"] = backup
        self.assertEqual(
            neo_health.finalize_collection(health, True, self.db_path), 0
        )

        rows = self.checks()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["verification_id"], backup["verification_id"])
        self.assertIsNotNone(rows[0]["health_id"])

    def test_repeated_persistence_of_same_id_is_idempotent(self):
        backup = self.collect()

        for _ in range(3):
            neo_health.persist_system_backup_check(
                backup, db_path=self.db_path
            )

        rows = self.checks()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["verification_id"], backup["verification_id"])


class SqliteRobustnessTests(unittest.TestCase):
    """E4 — política única de conexão e retry idempotente sob contenção."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.db_path = os.path.join(self.temp_dir.name, "health.db")

        # Sem o volume montado, a verificação é 'unavailable' e nenhum
        # caminho real é acessado.
        mounted = patch.object(
            neo_health, "backup_volume_is_mounted", return_value=False,
        )
        mounted.start()
        self.addCleanup(mounted.stop)

    def verify(self, **overrides):
        backup = neo_health.collect_system_backup(
            os.path.join(self.temp_dir.name, "inexistente")
        )
        backup.update(overrides)
        return backup

    def checks(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            return [
                dict(row)
                for row in conn.execute(
                    "SELECT * FROM system_backup_checks ORDER BY id"
                )
            ]

    # ---------------------------------------------------------
    # Conexão
    # ---------------------------------------------------------

    def test_connect_health_db_sets_busy_timeout_and_keeps_delete_full(self):
        conn = neo_health.connect_health_db(self.db_path)
        self.addCleanup(conn.close)

        self.assertEqual(
            conn.execute("PRAGMA busy_timeout").fetchone()[0], 30000
        )
        self.assertEqual(
            conn.execute("PRAGMA journal_mode").fetchone()[0], "delete"
        )
        self.assertEqual(conn.execute("PRAGMA synchronous").fetchone()[0], 2)

    def test_real_writes_keep_journal_delete_and_synchronous_full(self):
        health = sample()
        health["system_backup"] = self.verify(status="ok")
        neo_health.finalize_collection(health, True, self.db_path)

        with sqlite3.connect(self.db_path) as conn:
            self.assertEqual(
                conn.execute("PRAGMA journal_mode").fetchone()[0], "delete"
            )
            self.assertEqual(
                conn.execute("PRAGMA synchronous").fetchone()[0], 2
            )

    # ---------------------------------------------------------
    # Detecção de contenção
    # ---------------------------------------------------------

    def test_is_contention_error_distinguishes_locked_and_busy(self):
        self.assertTrue(
            neo_health.is_contention_error(
                sqlite3.OperationalError("database is locked")
            )
        )
        self.assertTrue(
            neo_health.is_contention_error(
                sqlite3.OperationalError("database is busy")
            )
        )
        self.assertFalse(
            neo_health.is_contention_error(
                sqlite3.OperationalError("no such table: health")
            )
        )
        self.assertFalse(
            neo_health.is_contention_error(ValueError("database is locked"))
        )

    # ---------------------------------------------------------
    # Retry limitado
    # ---------------------------------------------------------

    def test_run_with_retry_succeeds_after_transient_contention(self):
        calls = {"count": 0}

        def operation():
            calls["count"] += 1
            if calls["count"] < 3:
                raise sqlite3.OperationalError("database is locked")
            return "ok"

        result = neo_health.run_with_retry(
            operation, description="teste", base_delay=0, max_delay=0,
        )

        self.assertEqual(result, "ok")
        self.assertEqual(calls["count"], 3)

    def test_run_with_retry_propagates_non_contention_immediately(self):
        calls = {"count": 0}

        def operation():
            calls["count"] += 1
            raise sqlite3.OperationalError("no such table: health")

        with self.assertRaises(sqlite3.OperationalError):
            neo_health.run_with_retry(
                operation, description="teste", base_delay=0, max_delay=0,
            )

        self.assertEqual(calls["count"], 1)

    def test_run_with_retry_raises_clear_error_when_exhausted(self):
        calls = {"count": 0}

        def operation():
            calls["count"] += 1
            raise sqlite3.OperationalError("database is locked")

        with self.assertRaises(sqlite3.OperationalError) as context:
            neo_health.run_with_retry(
                operation, description="gravar a verificação", attempts=3,
                base_delay=0, max_delay=0,
            )

        self.assertIn("gravar a verificação", str(context.exception))
        self.assertIn("3 tentativas", str(context.exception))
        self.assertEqual(calls["count"], 3)

    # ---------------------------------------------------------
    # Idempotência do retry
    # ---------------------------------------------------------

    def test_persist_retries_contention_without_duplication(self):
        backup = self.verify(status="ok")
        real = neo_health._upsert_system_backup_check
        calls = {"count": 0}

        def flaky(conn, *args, **kwargs):
            calls["count"] += 1
            if calls["count"] == 1:
                raise sqlite3.OperationalError("database is locked")
            return real(conn, *args, **kwargs)

        with patch.object(
            neo_health, "_upsert_system_backup_check", flaky,
        ), patch.object(neo_health, "DB_RETRY_BASE_DELAY", 0):
            neo_health.persist_system_backup_check(
                backup, db_path=self.db_path,
            )

        rows = self.checks()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["verification_id"], backup["verification_id"])
        self.assertEqual(calls["count"], 2)

    def test_persist_does_not_retry_non_contention_error(self):
        backup = self.verify(status="ok")

        with patch.object(
            neo_health,
            "_upsert_system_backup_check",
            side_effect=sqlite3.OperationalError("no such table: health"),
        ) as upsert:
            with self.assertRaises(sqlite3.OperationalError):
                neo_health.persist_system_backup_check(
                    backup, db_path=self.db_path,
                )

        self.assertEqual(upsert.call_count, 1)

    def test_save_health_does_not_retry(self):
        """`INSERT INTO health` não é idempotente: nunca é repetido."""

        health = sample()

        with patch.object(
            neo_health,
            "initialize_health_schema",
            side_effect=sqlite3.OperationalError("database is locked"),
        ) as initialize:
            with self.assertRaises(sqlite3.OperationalError):
                neo_health.save_health(health, self.db_path)

        self.assertEqual(initialize.call_count, 1)

    # ---------------------------------------------------------
    # Fechamento das conexões
    # ---------------------------------------------------------

    def test_health_db_connection_is_closed_on_exit(self):
        with neo_health.health_db_connection(self.db_path) as conn:
            conn.execute("SELECT 1")

        with self.assertRaises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")

    # ---------------------------------------------------------
    # Contenção REAL (lock do SQLite, sem simular OperationalError)
    # ---------------------------------------------------------

    def test_persist_waits_for_a_real_write_lock(self):
        """Contenção REAL: a instrução de escrita de B só conclui após A
        liberar o lock. A confirmação usa o trace do SQLite (B chegou À
        INSTRUÇÃO de escrita), não um sinal anterior à chamada.
        """

        backup = self.verify(status="ok")

        setup = neo_health.connect_health_db(self.db_path)
        neo_health.initialize_health_schema(setup)
        setup.close()

        # Conexão A retém um lock de ESCRITA real.
        holder = neo_health.connect_health_db(self.db_path)
        holder.isolation_level = None
        holder.execute("BEGIN IMMEDIATE")
        holder.execute(
            "INSERT INTO health (timestamp) VALUES ('2026-11-01T07:30:00')"
        )

        attempted = threading.Event()
        finished = threading.Event()
        outcome = {}

        def on_statement(statement):
            """Sinaliza a instrução de escrita do UPSERT em system_backup_checks.

            Reconhece especificamente o `INSERT INTO system_backup_checks`
            usado por `_upsert_system_backup_check` — e NÃO a migração, que
            usa `INSERT OR IGNORE INTO system_backup_checks`.
            """

            normalized = " ".join(statement.split()).upper()

            if normalized.startswith("INSERT INTO SYSTEM_BACKUP_CHECKS"):
                attempted.set()

        real_connect = neo_health.connect_health_db

        def traced_connect(db_path):
            conn = real_connect(db_path)
            conn.set_trace_callback(on_statement)
            return conn

        def run():
            try:
                outcome["id"] = neo_health.persist_system_backup_check(
                    backup, db_path=self.db_path,
                )
            except Exception as error:  # reportado no assert
                outcome["error"] = error
            finally:
                finished.set()

        worker = threading.Thread(target=run, daemon=True)

        try:
            # A migração legada é ISOLADA neste fixture: não há linhas
            # legadas e ela executaria outro INSERT em system_backup_checks
            # (bloqueado ANTES do upsert), impedindo que a tentativa
            # sinalizada seja exatamente a instrução do upsert.
            with patch.object(
                neo_health, "migrate_legacy_backup_checks", lambda conn: 0,
            ), patch.object(
                neo_health, "connect_health_db", traced_connect,
            ), patch.object(
                neo_health, "DB_BUSY_TIMEOUT_MS", 5000,
            ), patch.object(neo_health, "DB_RETRY_BASE_DELAY", 0):
                worker.start()

                # (3) B chegou à INSTRUÇÃO de escrita do upsert (trace)...
                self.assertTrue(attempted.wait(timeout=5))
                # (4) ...e, com o lock retido, ainda NÃO concluiu.
                self.assertFalse(finished.wait(timeout=0.5))

                # (5) libera o lock de A.
                holder.commit()

                # (6) B conclui.
                self.assertTrue(finished.wait(timeout=10))
        finally:
            # Libera o lock e encerra a thread mesmo em caso de falha.
            try:
                holder.commit()
            except sqlite3.Error:
                pass
            holder.close()

            worker.join(timeout=10)

            if worker.is_alive():
                self.fail(
                    "a thread da persistência não terminou após "
                    "worker.join(10)"
                )

        self.assertNotIn("error", outcome)
        self.assertEqual(outcome["id"], backup["verification_id"])

        # (7) exatamente um registro para o verification_id, sem órfãos.
        rows = self.checks()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["verification_id"], backup["verification_id"])

        with sqlite3.connect(self.db_path) as conn:
            orphans = conn.execute(
                "SELECT COUNT(*) FROM system_backup_checks "
                "WHERE health_id IS NOT NULL "
                "AND health_id NOT IN (SELECT id FROM health)"
            ).fetchone()[0]

        self.assertEqual(orphans, 0)


class UpdateClassificationTests(unittest.TestCase):
    """Atualizações pendentes: só o que o `apt-get upgrade` aplica conta."""

    def query(self, **scenario):
        with patch.object(
            neo_health.subprocess,
            "run",
            return_value=apt_result(apt_simulation(**scenario)),
        ) as run:
            updates = neo_health.get_updates()
        return updates, run

    # ----------------------------------------------------------
    # Cenários da tabela de aceitação
    # ----------------------------------------------------------

    def test_neo_current_situation_has_no_applicable_updates(self):
        """4 phased + 3 kept back, 0 aplicáveis: nada a alertar."""
        phased = ("libdrm-amdgpu1", "libdrm-common", "libdrm-intel1", "libdrm2")
        kept_back = ("libegl-mesa0", "libgbm1", "mesa-libgallium")

        updates, _ = self.query(phased=phased, kept_back=kept_back)

        self.assertEqual(updates["total"], 0)
        self.assertEqual(updates["important"], 0)
        self.assertEqual(updates["phased"], 4)
        self.assertEqual(updates["kept_back"], 3)
        self.assertEqual(updates["phased_packages"], sorted(phased))
        self.assertEqual(updates["kept_back_packages"], sorted(kept_back))

    def test_normal_updates_are_applicable_and_counted(self):
        names = ("curl", "libssl3", "openssh-client", "tar", "vim")

        updates, _ = self.query(upgraded=names, security=("libssl3", "curl"))

        self.assertEqual(updates["total"], 5)
        self.assertEqual(updates["important"], 2)
        self.assertEqual(updates["phased"], 0)
        self.assertEqual(updates["kept_back"], 0)

    def test_only_phased_updates_are_not_applicable(self):
        phased = ("libdrm-common", "libdrm2", "libdrm-intel1", "libdrm-amdgpu1")

        updates, _ = self.query(phased=phased)

        self.assertEqual(updates["total"], 0)
        self.assertEqual(updates["important"], 0)
        self.assertEqual(updates["phased"], 4)
        self.assertEqual(updates["kept_back"], 0)
        self.assertEqual(
            neo_health.describe_retained_updates(updates), "4 phasing"
        )

    def test_only_kept_back_updates_are_not_applicable(self):
        kept_back = ("libegl-mesa0", "libgbm1", "mesa-libgallium")

        updates, _ = self.query(kept_back=kept_back)

        self.assertEqual(updates["total"], 0)
        self.assertEqual(updates["phased"], 0)
        self.assertEqual(updates["kept_back"], 3)
        self.assertEqual(
            neo_health.describe_retained_updates(updates), "3 kept back"
        )

    def test_mixed_situation_counts_only_applicable_updates(self):
        updates, _ = self.query(
            upgraded=("curl", "libssl3"),
            security=("libssl3",),
            phased=("libdrm-common", "libdrm2", "libdrm-intel1", "libdrm-amdgpu1"),
            kept_back=("libegl-mesa0", "libgbm1", "mesa-libgallium"),
        )

        self.assertEqual(updates["total"], 2)
        self.assertEqual(updates["important"], 1)
        self.assertEqual(updates["phased"], 4)
        self.assertEqual(updates["kept_back"], 3)

    def test_no_updates_at_all_is_zero_not_indeterminate(self):
        updates, _ = self.query()

        self.assertEqual(updates, {
            "total": 0,
            "important": 0,
            "phased": 0,
            "kept_back": 0,
            "phased_packages": [],
            "kept_back_packages": [],
        })
        self.assertIsNone(neo_health.describe_retained_updates(updates))

    # ----------------------------------------------------------
    # Robustez da classificação
    # ----------------------------------------------------------

    def test_verbatim_neo_output_from_the_ticket(self):
        """Saída real relatada: 0 aplicáveis, 4 phased, 3 kept back."""
        stdout = (
            "Reading package lists...\n"
            "Building dependency tree...\n"
            "Reading state information...\n"
            "Calculating upgrade...\n"
            "The following upgrades have been deferred due to phasing:\n"
            "  libdrm-amdgpu1 libdrm-common libdrm-intel1 libdrm2\n"
            "\n"
            "The following packages have been kept back:\n"
            "  libegl-mesa0 libgbm1 mesa-libgallium\n"
            "0 upgraded, 0 newly installed, 0 to remove and 7 not upgraded.\n"
        )

        parsed = neo_health.parse_upgrade_simulation(stdout)

        self.assertEqual(parsed["applicable"], [])
        self.assertEqual(parsed["important"], 0)
        self.assertEqual(parsed["phased"], [
            "libdrm-amdgpu1", "libdrm-common", "libdrm-intel1", "libdrm2",
        ])
        self.assertEqual(parsed["kept_back"], [
            "libegl-mesa0", "libgbm1", "mesa-libgallium",
        ])

    def test_inst_line_with_trailing_replaces_list_is_valid(self):
        """O APT pode fechar a linha `Inst` com listas de substituição."""
        name, suite = neo_health.parse_inst_line(
            "Inst parted [3.6-6] (3.6-6ubuntu0.1 "
            "Ubuntu:26.04/resolute-security [amd64]) []"
        )

        self.assertEqual((name, suite), ("parted", "resolute-security"))

    def test_verbatim_output_with_trailing_lists_is_classified(self):
        """Saída real de 2026-12-07: 13 aplicáveis (2 com `[]`) e 3 retidas.

        Antes da correção, as linhas terminadas em `[]` eram descartadas: o
        total reconhecido (11) divergia do resumo (13) e a classificação
        virava indeterminada — as 9 atualizações de segurança não alertavam.
        """
        stdout = "\n".join([
            "Reading package lists...",
            "Building dependency tree...",
            "Reading state information...",
            "Calculating upgrade...",
            "The following packages have been kept back:",
            "  linux-generic linux-headers-generic linux-image-generic",
            "The following packages will be upgraded:",
            "  bpftool libicu78 libopeniscsiusr libparted2t64 libzstd1",
            "  linux-libc-dev linux-perf linux-tools-common login.defs",
            "  open-iscsi parted passwd zstd",
            "13 upgraded, 0 newly installed, 0 to remove and 3 not upgraded.",
            "Inst open-iscsi [2.1.11-3ubuntu3.1] (2.1.11-3ubuntu3.2 "
            "Ubuntu:26.04/resolute-security [amd64]) []",
            "Inst libopeniscsiusr [2.1.11-3ubuntu3.1] "
            "(2.1.11-3ubuntu3.2 Ubuntu:26.04/resolute-security [amd64])",
            "Inst libzstd1 [1.5.7+dfsg-3] (1.5.7+dfsg-3ubuntu0.1 "
            "Ubuntu:26.04/resolute-security [amd64])",
            "Inst login.defs [1:4.17.4-2ubuntu3] (1:4.17.4-2ubuntu3.1 "
            "Ubuntu:26.04/resolute-security [all])",
            "Inst passwd [1:4.17.4-2ubuntu3] (1:4.17.4-2ubuntu3.1 "
            "Ubuntu:26.04/resolute-security [amd64])",
            "Inst parted [3.6-6] (3.6-6ubuntu0.1 "
            "Ubuntu:26.04/resolute-security [amd64]) []",
            "Inst libparted2t64 [3.6-6] (3.6-6ubuntu0.1 "
            "Ubuntu:26.04/resolute-security [amd64])",
            "Inst bpftool [7.7.0+7.0.0-44.44] (7.7.0+7.0.0-48.48 "
            "Ubuntu:26.04/resolute-updates [amd64])",
            "Inst libicu78 [78.2-2ubuntu1] (78.2-2ubuntu1.1 "
            "Ubuntu:26.04/resolute-security [amd64])",
            "Inst linux-libc-dev [7.0.0-44.44] (7.0.0-48.48 "
            "Ubuntu:26.04/resolute-updates [amd64])",
            "Inst linux-perf [7.0.0-44.44] (7.0.0-48.48 "
            "Ubuntu:26.04/resolute-updates [amd64])",
            "Inst linux-tools-common [7.0.0-44.44] (7.0.0-48.48 "
            "Ubuntu:26.04/resolute-updates [all])",
            "Inst zstd [1.5.7+dfsg-3] (1.5.7+dfsg-3ubuntu0.1 "
            "Ubuntu:26.04/resolute-security [amd64])",
        ])

        parsed = neo_health.parse_upgrade_simulation(stdout)

        self.assertIsNotNone(parsed)
        self.assertEqual(len(parsed["applicable"]), 13)
        self.assertEqual(parsed["important"], 9)
        self.assertEqual(parsed["kept_back"], [
            "linux-generic", "linux-headers-generic", "linux-image-generic",
        ])
        self.assertEqual(parsed["phased"], [])

    def test_block_order_and_inst_position_do_not_matter(self):
        stdout = "\n".join([
            "Reading package lists...",
            "Inst curl [1.0-1] (2.0-1 Ubuntu:24.04/noble-security [amd64])",
            "Inst vim [1.0-1] (2.0-1 Ubuntu:24.04/noble-updates [amd64])",
            "The following packages have been kept back:",
            "  mesa-libgallium",
            "  libgbm1 libegl-mesa0",
            "The following upgrades have been deferred due to phasing:",
            "  libdrm2 libdrm-common",
            "  libdrm-intel1 libdrm-amdgpu1",
            "2 upgraded, 0 newly installed, 0 to remove and 7 not upgraded.",
        ])

        parsed = neo_health.parse_upgrade_simulation(stdout)

        self.assertEqual(parsed["applicable"], ["curl", "vim"])
        self.assertEqual(parsed["important"], 1)
        self.assertEqual(parsed["phased"], [
            "libdrm-amdgpu1", "libdrm-common", "libdrm-intel1", "libdrm2",
        ])
        self.assertEqual(parsed["kept_back"], [
            "libegl-mesa0", "libgbm1", "mesa-libgallium",
        ])

    def test_architecture_qualified_packages_match_the_inst_lines(self):
        stdout = "\n".join([
            "Inst libssl3t64:amd64 [1.0-1] "
            "(2.0-1 Ubuntu:24.04/noble-security [amd64])",
            "1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.",
        ])

        parsed = neo_health.parse_upgrade_simulation(stdout)

        self.assertEqual(parsed["applicable"], ["libssl3t64"])
        self.assertEqual(parsed["important"], 1)

    def test_apt_execution_failure_is_undefined_not_zero(self):
        failures = (
            OSError("apt-get ausente"),
            subprocess.TimeoutExpired("apt-get", 30),
        )

        for failure in failures:
            with patch.object(neo_health.subprocess, "run", side_effect=failure):
                self.assertIsNone(neo_health.get_updates())

        # Código de saída diferente de zero: erro, não "sem atualizações".
        with patch.object(
            neo_health.subprocess,
            "run",
            return_value=apt_result("E: não foi possível abrir o cache", 100),
        ):
            self.assertIsNone(neo_health.get_updates())

    def test_unreadable_simulation_output_is_undefined_not_zero(self):
        # Saída vazia com sucesso aparente: sem resumo, não há evidência.
        with patch.object(
            neo_health.subprocess, "run", return_value=apt_result("")
        ):
            self.assertIsNone(neo_health.get_updates())

        # Resumo diz 3 atualizações, mas nenhuma linha `Inst` as identifica.
        incoherent = "\n".join([
            "Reading package lists...",
            "3 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.",
        ])
        self.assertIsNone(neo_health.parse_upgrade_simulation(incoherent))

    def test_query_is_a_read_only_simulation_in_c_locale_with_timeout(self):
        _, run = self.query(upgraded=("curl",))

        command = run.call_args.args[0]
        options = run.call_args.kwargs

        self.assertEqual(command, ["apt-get", "-s", "upgrade"])
        self.assertFalse(
            {"install", "dist-upgrade", "-y",
             "--with-new-pkgs", "--allow-change-held-packages"}
            & set(command)
        )
        self.assertTrue(options["capture_output"])
        self.assertEqual(options["timeout"], 30)
        self.assertEqual(options["env"]["LC_ALL"], "C")
        self.assertEqual(options["env"]["LANG"], "C")
        self.assertEqual(options["env"]["LANGUAGE"], "C")

    def test_retained_updates_never_override_the_applicable_count(self):
        """A contagem vem das linhas `Inst`, não de `apt list --upgradable`."""
        updates, run = self.query(
            upgraded=("curl",),
            phased=("a", "b"),
            kept_back=("c",),
        )

        self.assertEqual(updates["total"], 1)
        self.assertIn("-s", run.call_args.args[0])
        self.assertNotIn("list", run.call_args.args[0])
        self.assertNotIn("--upgradable", run.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
