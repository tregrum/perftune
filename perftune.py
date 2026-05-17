#!/usr/bin/env python3
import argparse
import logging
import os
import platform
import re
import subprocess
import sys
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path

import yaml


class Color:
    GREEN = "\033[92m"
    RED = "\033[91m"
    YELLOW = "\033[93m"
    CYAN = "\033[96m"
    BOLD = "\033[1m"
    END = "\033[0m"


class PerformanceAuditTool:
    def __init__(self, config_dir="config", role=None, log_file=None):
        self.config_dir = config_dir
        self.role = role
        self.hostname = platform.node().split(".")[0]
        self.report = {}
        self.stats = {"pass": 0, "fail": 0, "warn": 0}
        self.os_id, self.platform_id = self._get_os_id()
        self.model_id = self._get_model_id()
        self.logger = self._setup_logger(log_file)

    def _setup_logger(self, log_file):
        logger = logging.getLogger("perftune")
        logger.setLevel(logging.INFO)
        formatter = logging.Formatter("%(asctime)s - %(levelname)s - %(message)s")

        if log_file:
            try:
                fh = logging.FileHandler(log_file)
                fh.setFormatter(formatter)
                logger.addHandler(fh)
            except Exception as e:
                print(f"{Color.RED}Failed to setup log file: {e}{Color.END}")
        else:
            logger.addHandler(logging.NullHandler())

        return logger

    def log(self, message, level="INFO"):
        if level == "INFO":
            self.logger.info(message)
        elif level == "ERROR":
            self.logger.error(message)
        elif level == "WARNING":
            self.logger.warning(message)

    def run_cmd(self, cmd, check=True):
        try:
            result = subprocess.run(
                cmd, shell=True, capture_output=True, text=True, check=check
            )
            return result.stdout.strip()
        except subprocess.CalledProcessError as e:
            return e.stdout.strip() or e.stderr.strip()
        except Exception:
            return "N/A"

    def _read_file_safe(self, path):
        try:
            return Path(path).read_text().strip()
        except (PermissionError, OSError):
            return "N/A"

    def _get_os_id(self):
        os_id = None
        platform_id = None
        os_release_path = Path("/etc/os-release")
        if not os_release_path.exists():
            return None, None

        with open(os_release_path, "r") as f:
            data = {
                k.strip(): v.strip().strip('"')
                for k, v in (line.split("=", 1) for line in f if "=" in line)
            }

        os_id = data.get("ID")
        version_id = data.get("VERSION_ID")

        if os_id in ["rhel", "centos", "rocky", "almalinux"]:
            major_version = version_id.split(".")[0]
            platform_id = f"el{major_version}"

        return os_id, platform_id

    def _get_model_id(self):
        dmi_product = self.run_cmd("dmidecode -s system-product-name").lower()
        if "vmware" in dmi_product:
            return "vmware"
        if "qemu" in dmi_product or "kvm" in dmi_product:
            return "qemu"

        virt_tool = self.run_cmd("systemd-detect-virt")
        if virt_tool in ["qemu", "kvm", "bochs"]:
            return "qemu"
        if virt_tool == "vmware":
            return "vmware"

        return dmi_product.replace("poweredge ", "").strip().replace(" ", "_")

    def get_physical_disks_for_path(self, path):
        # Resolve mount source first using findmnt as lsblk might not accept mount points directly
        mount_source = self.run_cmd(
            f"findmnt -n -o SOURCE --target {path}", check=False
        )

        # If findmnt returns a path (starts with /), use it. Otherwise (e.g. error msg, tmpfs, overlay), try path directly as fallback or it might just fail safely.
        target = mount_source if mount_source and mount_source.startswith("/") else path

        output = self.run_cmd(f"lsblk -prsn -o NAME,TYPE {target}", check=False)
        phys_disks = set()
        for line in output.split("\n"):
            if "disk" in line:
                parts = line.split()
                if parts:
                    phys_disks.add(Path(parts[0]).name)
        return list(phys_disks)

    def collect_system_data(self, target_sysctls):
        model_id = self.model_id

        os_pretty_name = "N/A"
        os_release_path = Path("/etc/os-release")
        if os_release_path.exists():
            with open(os_release_path, "r") as f:
                data = {
                    k.strip(): v.strip().strip('"')
                    for k, v in (line.split("=", 1) for line in f if "=" in line)
                }
            os_pretty_name = data.get("PRETTY_NAME", "N/A")

        kernel_version = self.run_cmd("uname -r")

        block_report = {}
        # Use -P for parseable key="value" output. Add SERIAL and WWN for udev rules.
        devices_output = self.run_cmd("lsblk -P -n -o NAME,TYPE,TRAN,SERIAL,WWN")

        for line in devices_output.split("\n"):
            if not line:
                continue

            # Parse KEY="value" pairs
            dev_info = {}
            for match in re.finditer(r'([A-Z]+)="([^"]*)"', line):
                dev_info[match.group(1)] = match.group(2)

            name = dev_info.get("NAME")
            if not name:
                continue
            if dev_info.get("TYPE") != "disk":
                continue

            transport = dev_info.get("TRAN", "local")
            serial = dev_info.get("SERIAL", "")
            wwn = dev_info.get("WWN", "")

            # Resolve queue path, checking for HW controller alternate names (nvmecXnY)
            queue_dir = Path(f"/sys/block/{name}/queue")
            if (
                not queue_dir.exists() or not (queue_dir / "nr_requests").exists()
            ) and name.startswith("nvme"):
                match = re.match(r"^nvme(\d+)n(\d+)$", name)
                if match:
                    alt_name = f"nvmec{match.group(1)}n{match.group(2)}"
                    alt_queue = Path(f"/sys/block/{alt_name}/queue")
                    if alt_queue.exists():
                        queue_dir = alt_queue

            rot_path = queue_dir / "rotational"
            if name.startswith("nvme"):
                dtype = "nvme"
            elif name.startswith("vd"):
                dtype = "virtio"
            elif transport in ["fc", "iscsi"]:
                dtype = "san"
            else:
                dtype = (
                    "rotational"
                    if rot_path.exists() and rot_path.read_text().strip() == "1"
                    else "ssd"
                )

            nr_path = queue_dir / "nr_requests"
            sched_path = queue_dir / "scheduler"
            active_sched = "N/A"
            if sched_path.exists():
                match = re.search(r"\[(.*?)\]", sched_path.read_text())
                if match:
                    active_sched = match.group(1)

            block_report[name] = {
                "type": dtype,
                "identifiers": {"serial": serial, "wwn": wwn},
                "rotational": {
                    "value": rot_path.read_text().strip()
                    if rot_path.exists()
                    else "N/A",
                    "path": str(rot_path),
                },
                "nr_requests": {
                    "value": nr_path.read_text().strip() if nr_path.exists() else "N/A",
                    "path": str(nr_path),
                },
                "scheduler": {"value": active_sched, "path": str(sched_path)},
            }

        gov_path_str = "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"
        governor = (
            self._read_file_safe(gov_path_str) if Path(gov_path_str).exists() else "N/A"
        )

        thp_path_str = "/sys/kernel/mm/transparent_hugepage/enabled"
        thp_enabled = "N/A"
        if Path(thp_path_str).exists():
            content = self._read_file_safe(thp_path_str)
            if content != "N/A":
                match = re.search(r"\[(.*?)\]", content)
                if match:
                    thp_enabled = match.group(1)

        idle_driver_path = Path("/sys/devices/system/cpu/cpuidle/current_driver")
        cstate_path_str, cstate_param_name, max_cstate = "N/A", "max_cstate", "N/A"
        idle_states = {}
        if idle_driver_path.exists():
            idle_driver = self._read_file_safe(idle_driver_path)
            if idle_driver == "intel_idle":
                cstate_path_str = "/sys/module/intel_idle/parameters/max_cstate"
                cstate_param_name = "intel_idle.max_cstate"
            elif idle_driver == "acpi_idle":
                cstate_path_str = "/sys/module/processor/parameters/max_cstate"
                cstate_param_name = "processor.max_cstate"
            if Path(cstate_path_str).exists():
                max_cstate = self._read_file_safe(cstate_path_str)

            # Collect detailed cpuidle states from cpu0
            cpuidle_base = Path("/sys/devices/system/cpu/cpu0/cpuidle")
            if cpuidle_base.exists():
                for state_dir in sorted(cpuidle_base.glob("state*")):
                    s_idx = state_dir.name
                    s_name = self._read_file_safe(state_dir / "name")
                    s_disable = self._read_file_safe(state_dir / "disable")
                    idle_states[s_idx] = {"name": s_name, "disable": s_disable}

        nr_hugepages = self.run_cmd("sysctl -n vm.nr_hugepages")

        prereqs = {"packages": {}, "services": {}}
        for pkg in ["tuned", "sysstat", "kernel-tools", "numactl"]:
            prereqs["packages"][pkg] = {
                "installed": subprocess.run(
                    f"rpm -q {pkg}", shell=True, capture_output=True
                ).returncode
                == 0
            }

        for svc in ["tuned", "irqbalance", "sysstat"]:
            active_status = self.run_cmd(f"systemctl is-active {svc}")
            enabled_status = self.run_cmd(f"systemctl is-enabled {svc}")
            prereqs["services"][svc] = {
                "active": "inactive"
                if "inactive" in active_status or "Failed" in active_status
                else "active",
                "enabled": "disabled"
                if "disabled" in enabled_status or "Failed" in enabled_status
                else "enabled",
            }
        if prereqs["services"].get("tuned", {}).get("active") == "active":
            tuned_output = self.run_cmd("tuned-adm active")
            prereqs["services"]["tuned"]["profile"] = (
                tuned_output.split(":")[-1].strip()
                if "Current active profile:" in tuned_output
                else "N/A"
            )

        network_report = {"interfaces": {}, "global": {}}
        network_report["global"]["tcp_congestion_control"] = {
            "value": self.run_cmd("sysctl -n net.ipv4.tcp_congestion_control"),
            "path": "net.ipv4.tcp_congestion_control",
        }

        interfaces = sorted(
            [
                d.name
                for d in Path("/sys/class/net").iterdir()
                if d.is_dir() and d.name != "lo"
            ]
        )
        for iface in interfaces:
            iface_data = {}
            # Ring Buffer
            g_output = self.run_cmd(f"ethtool -g {iface}")
            if "Cannot get" not in g_output:
                iface_data["ring_buffer"] = {
                    "rx": {
                        "value": re.search(r"RX:\s*(\d+)", g_output).group(1)
                        if re.search(r"RX:\s*(\d+)", g_output)
                        else "N/A"
                    },
                    "tx": {
                        "value": re.search(r"TX:\s*(\d+)", g_output).group(1)
                        if re.search(r"TX:\s*(\d+)", g_output)
                        else "N/A"
                    },
                }
            # Coalesce
            c_output = self.run_cmd(f"ethtool -c {iface}")
            if "Cannot get" not in c_output:
                iface_data["coalesce"] = {
                    "rx_usecs": {
                        "value": re.search(r"rx-usecs:\s*(\d+)", c_output).group(1)
                        if re.search(r"rx-usecs:\s*(\d+)", c_output)
                        else "N/A"
                    },
                    "tx_usecs": {
                        "value": re.search(r"tx-usecs:\s*(\d+)", c_output).group(1)
                        if re.search(r"tx-usecs:\s*(\d+)", c_output)
                        else "N/A"
                    },
                }
            # Offload
            k_output = self.run_cmd(f"ethtool -k {iface}")
            if "Cannot get" not in k_output:
                offloads = {}
                for line in k_output.splitlines():
                    match = re.search(r"^\s*([a-zA-Z0-9-]+):\s+(on|off)", line)
                    if match:
                        feature, status = match.groups()
                        offloads[feature.replace("-", "_")] = {"value": status}
                iface_data["offload"] = offloads
            network_report["interfaces"][iface] = iface_data

        self.report = {
            "os_pretty_name": os_pretty_name,
            "kernel_version": kernel_version,
            "model_id": model_id,
            "sysctl": {p: self.run_cmd(f"sysctl -n {p}") for p in target_sysctls},
            "block_devices": block_report,
            "cpu_governor": {"value": governor, "path": gov_path_str},
            "cpu_idle": {
                "value": max_cstate,
                "path": cstate_path_str,
                "param_name": cstate_param_name,
                "states": idle_states,
                "driver": idle_driver if idle_driver_path.exists() else "N/A",
            },
            "thp_enabled": {"value": thp_enabled, "path": thp_path_str},
            "static_hugepages": {"value": nr_hugepages, "path": "vm.nr_hugepages"},
            "prerequisites": prereqs,
            "network": network_report,
        }

    def load_config(self):
        def load_yaml(path):
            p = Path(self.config_dir) / path
            return yaml.safe_load(f) if p.exists() and (f := p.read_text()) else {}

        def deep_merge(base, overrides):
            for k, v in overrides.items():
                if (
                    k in base
                    and isinstance(base.get(k), Mapping)
                    and isinstance(v, Mapping)
                ):
                    base[k] = deep_merge(base[k], v)
                else:
                    base[k] = v
            return base

        config = load_yaml("defaults.yml")
        model_id = self.model_id
        files_to_check = [
            f"os/{self.os_id}.yml" if self.os_id else None,
            f"os/{self.platform_id}.yml" if self.platform_id else None,
            f"models/{model_id}.yml",
            f"roles/{self.role}.yml" if self.role else None,
            f"roles/{self.role}-{self.os_id}.yml" if self.role and self.os_id else None,
            f"roles/{self.role}-{self.platform_id}.yml"
            if self.role and self.platform_id
            else None,
            f"models/{model_id}-{self.os_id}.yml" if model_id and self.os_id else None,
            f"models/{model_id}-{self.platform_id}.yml"
            if model_id and self.platform_id
            else None,
            f"models/{self.role}-{model_id}.yml" if self.role and model_id else None,
            f"hosts/{self.hostname}.yml",
        ]
        for f in filter(None, files_to_check):
            config = deep_merge(config, load_yaml(f))
        return config

    def _audit_item(self, param_name, curr_v, target_v, label="", indent=2):
        prefix = " " * indent
        label_str = f" | {label}" if label else ""

        if target_v is None or target_v == "":
            status = f"{Color.CYAN}[INFO]{Color.END}"
        else:
            is_pass = str(curr_v) == str(target_v)
            if is_pass:
                status = f"{Color.GREEN}[PASS]{Color.END}"
                self.stats["pass"] += 1
            else:
                status = f"{Color.YELLOW}[DIFF]{Color.END}"
                self.stats["fail"] += 1

        print(
            f"{prefix}{status} {param_name:<35} : {curr_v} (Target: {target_v or 'audit-only'}){label_str}"
        )

    def generate_snapshot(self, filepath, sections=None, comment=None):
        comment_line = f"# Comment: {comment}\n" if comment else ""
        header = f"""
# Snapshot generated for: {self.hostname}
# Timestamp: {datetime.now(timezone.utc).isoformat()}
{comment_line}# OS: {self.report.get("os_pretty_name", "N/A")}
# Kernel: {self.report.get("kernel_version", "N/A")}
---
"""

        def filter_na_and_empty(data):
            if isinstance(data, dict):
                return {
                    k: v
                    for k, v in ((k, filter_na_and_empty(v)) for k, v in data.items())
                    if v not in ["N/A", None, {}]
                }
            return data

        # Default to all if sections is None or empty
        if not sections:
            sections = [
                "cpu",
                "memory",
                "storage",
                "network",
                "packages",
                "services",
                "kernel",
            ]

        snapshot_data = {}

        if "packages" in sections:
            if "prerequisites" not in snapshot_data:
                snapshot_data["prerequisites"] = {}
            snapshot_data["prerequisites"]["packages"] = [
                pkg
                for pkg, data in self.report["prerequisites"]["packages"].items()
                if data["installed"]
            ]

        if "services" in sections:
            if "prerequisites" not in snapshot_data:
                snapshot_data["prerequisites"] = {}
            snapshot_data["prerequisites"]["services"] = {
                svc: {k: v for k, v in data.items() if k != "active"}
                for svc, data in self.report["prerequisites"]["services"].items()
            }

        if "kernel" in sections:
            snapshot_data["sysctl"] = self.report["sysctl"]

        if "cpu" in sections:
            snapshot_data["cpu"] = {
                "governor": self.report["cpu_governor"]["value"],
                "max_cstate": self.report["cpu_idle"]["value"],
                "cpuidle_states": {
                    s_idx: info["disable"]
                    for s_idx, info in self.report["cpu_idle"].get("states", {}).items()
                },
            }

        if "memory" in sections:
            snapshot_data["memory"] = {
                "transparent_hugepage": self.report["thp_enabled"]["value"],
                "nr_hugepages": self.report["static_hugepages"]["value"],
            }

        if "storage" in sections:
            # Capture defaults by type (last seen wins) and itemize all devices for visibility
            defaults = {}
            devices = {}
            for dev, dev_info in self.report["block_devices"].items():
                dtype = dev_info["type"]
                settings = {
                    "nr_requests": dev_info["nr_requests"]["value"],
                    "scheduler": dev_info["scheduler"]["value"],
                    "rotational": dev_info["rotational"]["value"],
                }
                defaults[dtype] = settings
                devices[dev] = settings
                devices[dev]["type"] = dtype

            snapshot_data["block_tuning"] = {"defaults": defaults, "devices": devices}

        if "network" in sections:
            snapshot_data["network"] = {
                "global": {
                    "tcp_congestion_control": self.report["network"]["global"][
                        "tcp_congestion_control"
                    ]["value"]
                },
                "interfaces": {
                    iface: {
                        "ring_buffer": {
                            k: v["value"]
                            for k, v in iface_data.get("ring_buffer", {}).items()
                        },
                        "coalesce": {
                            k: v["value"]
                            for k, v in iface_data.get("coalesce", {}).items()
                        },
                        "offload": {
                            k: v["value"]
                            for k, v in iface_data.get("offload", {}).items()
                        },
                    }
                    for iface, iface_data in self.report["network"][
                        "interfaces"
                    ].items()
                },
            }

        with open(filepath, "w") as f:
            f.write(header.strip() + "\n")
            yaml.dump(filter_na_and_empty(snapshot_data), f, sort_keys=False)

    def run_audit(self, target):
        role_str = f" Role: {self.role.upper()}" if self.role else ""
        print(
            f"\n{Color.BOLD}PERFTUNE AUDIT: {self.hostname.upper()} (Model: {self.report['model_id'].upper()}{role_str}){Color.END}"
        )
        print(f"  OS: {self.report.get('os_pretty_name', 'N/A')}")
        print(f"  Kernel: {self.report.get('kernel_version', 'N/A')}")

        if prereq_targets := target.get("prerequisites"):
            print(f"\n{Color.CYAN}[ SECTION: PREREQUISITES ]{Color.END}")
            if "packages" in prereq_targets:
                print(f"  {Color.BOLD}Packages{Color.END}")
                for pkg in prereq_targets.get("packages", []):
                    installed = (
                        self.report["prerequisites"]["packages"]
                        .get(pkg, {})
                        .get("installed", False)
                    )
                    self._audit_item(
                        pkg,
                        "installed" if installed else "not-installed",
                        "installed",
                        indent=4,
                    )
            if "services" in prereq_targets:
                print(f"  {Color.BOLD}Services{Color.END}")
                for svc, desired in prereq_targets.get("services", {}).items():
                    print(f"    {Color.BOLD}Service: {svc}{Color.END}")
                    svc_info = self.report["prerequisites"]["services"].get(svc, {})
                    if "enabled" in desired:
                        self._audit_item(
                            "enabled",
                            svc_info.get("enabled", "N/A"),
                            desired["enabled"],
                            indent=6,
                        )
                        if desired["enabled"] == "enabled":
                            self._audit_item(
                                "active",
                                svc_info.get("active", "N/A"),
                                desired.get("active", "active"),
                                indent=6,
                            )
                    elif "active" in desired:
                        self._audit_item(
                            "active",
                            svc_info.get("active", "N/A"),
                            desired["active"],
                            indent=6,
                        )
                    if svc == "tuned" and "profile" in desired:
                        self._audit_item(
                            "profile",
                            svc_info.get("profile", "N/A"),
                            desired["profile"],
                            indent=6,
                        )

        if sysctl_targets := target.get("sysctl"):
            print(f"\n{Color.CYAN}[ SECTION: KERNEL SYSCTL ]{Color.END}")
            for param, target_v in sysctl_targets.items():
                self._audit_item(
                    param, self.report["sysctl"].get(param, "N/A"), target_v
                )

        if (network_targets := target.get("network")) is not None:
            print(f"\n{Color.CYAN}[ SECTION: NETWORK ]{Color.END}")
            global_targets = network_targets.get("global") or {}
            self._audit_item(
                "tcp_congestion_control",
                self.report["network"]["global"]["tcp_congestion_control"]["value"],
                global_targets.get("tcp_congestion_control"),
                label="Global",
            )

            for iface, iface_targets in network_targets.get("interfaces", {}).items():
                if iface in self.report["network"]["interfaces"]:
                    print(f"  {Color.BOLD}Interface: {iface}{Color.END}")
                    iface_data = self.report["network"]["interfaces"][iface]
                    if rb_targets := iface_targets.get("ring_buffer"):
                        self._audit_item(
                            "rx",
                            iface_data.get("ring_buffer", {})
                            .get("rx", {})
                            .get("value", "N/A"),
                            rb_targets.get("rx"),
                            label="Ring Buffer",
                            indent=4,
                        )
                        self._audit_item(
                            "tx",
                            iface_data.get("ring_buffer", {})
                            .get("tx", {})
                            .get("value", "N/A"),
                            rb_targets.get("tx"),
                            label="Ring Buffer",
                            indent=4,
                        )
                    if c_targets := iface_targets.get("coalesce"):
                        self._audit_item(
                            "rx_usecs",
                            iface_data.get("coalesce", {})
                            .get("rx_usecs", {})
                            .get("value", "N/A"),
                            c_targets.get("rx_usecs"),
                            label="Coalesce",
                            indent=4,
                        )
                        self._audit_item(
                            "tx_usecs",
                            iface_data.get("coalesce", {})
                            .get("tx_usecs", {})
                            .get("value", "N/A"),
                            c_targets.get("tx_usecs"),
                            label="Coalesce",
                            indent=4,
                        )
                    if o_targets := iface_targets.get("offload"):
                        for feature, target_v in o_targets.items():
                            self._audit_item(
                                feature,
                                iface_data.get("offload", {})
                                .get(feature, {})
                                .get("value", "N/A"),
                                target_v,
                                label="Offload",
                                indent=4,
                            )

        if (cpu_targets := target.get("cpu")) is not None:
            print(f"\n{Color.CYAN}[ SECTION: CPU ]{Color.END}")
            self._audit_item(
                "governor",
                self.report["cpu_governor"]["value"],
                cpu_targets.get("governor"),
            )
            self._audit_item(
                self.report["cpu_idle"]["param_name"],
                self.report["cpu_idle"]["value"],
                cpu_targets.get("max_cstate"),
            )

            idle_states = self.report["cpu_idle"].get("states", {})
            if idle_states:
                print(f"  {Color.BOLD}Idle States{Color.END}")
                states_targets = cpu_targets.get("cpuidle_states", {})
                for s_idx, state_info in idle_states.items():
                    curr_disable = state_info.get("disable", "N/A")
                    name = state_info.get("name", s_idx)
                    target_disable = states_targets.get(s_idx)
                    if target_disable is None:
                        target_disable = states_targets.get(name)
                    self._audit_item(
                        f"{s_idx} ({name}) disable",
                        curr_disable,
                        target_disable,
                        indent=4,
                    )

        if (mem_targets := target.get("memory")) is not None:
            print(f"\n{Color.CYAN}[ SECTION: MEMORY ]{Color.END}")
            self._audit_item(
                "transparent_hugepage",
                self.report["thp_enabled"]["value"],
                mem_targets.get("transparent_hugepage"),
            )
            self._audit_item(
                "vm.nr_hugepages",
                self.report["static_hugepages"]["value"],
                mem_targets.get("nr_hugepages"),
            )

        if (block_tuning := target.get("block_tuning")) is not None:
            print(f"\n{Color.CYAN}[ SECTION: STORAGE QUEUE ]{Color.END}")
            defaults = block_tuning.get("defaults") or {}

            # Parse overrides: normalize to dict {disk: {'nr_requests': ..., 'scheduler': ...}}
            device_overrides = {}
            for path, val in block_tuning.get("mount_overrides", {}).items():
                if not Path(path).exists():
                    continue

                # Normalize value to dict
                override_cfg = val if isinstance(val, dict) else {"nr_requests": val}

                for disk in self.get_physical_disks_for_path(path):
                    if disk not in device_overrides:
                        device_overrides[disk] = {}
                    device_overrides[disk].update(override_cfg)

            for dev, info in self.report["block_devices"].items():
                print(f"  {Color.BOLD}Device: {dev} (type: {info['type']}){Color.END}")
                type_defaults = defaults.get(info["type"], {})
                dev_overrides = device_overrides.get(dev, {})

                # rotational
                curr_v_rot = info.get("rotational", {}).get("value", "N/A")
                target_v_rot = dev_overrides.get("rotational") or type_defaults.get(
                    "rotational"
                )
                label_rot = (
                    f"Override"
                    if "rotational" in dev_overrides
                    else f"Default ({info['type']})"
                )
                self._audit_item("rotational", curr_v_rot, target_v_rot, label_rot, 4)

                # nr_requests
                curr_v_nr = info.get("nr_requests", {}).get("value", "N/A")
                target_v_nr = dev_overrides.get("nr_requests") or type_defaults.get(
                    "nr_requests"
                )
                label_nr = (
                    f"Override"
                    if "nr_requests" in dev_overrides
                    else f"Default ({info['type']})"
                )
                self._audit_item("nr_requests", curr_v_nr, target_v_nr, label_nr, 4)

                # scheduler
                curr_v_sched = info.get("scheduler", {}).get("value", "N/A")
                target_v_sched = dev_overrides.get("scheduler") or type_defaults.get(
                    "scheduler"
                )
                label_sched = (
                    f"Override"
                    if "scheduler" in dev_overrides
                    else f"Default ({info['type']})"
                )
                self._audit_item(
                    "scheduler", curr_v_sched, target_v_sched, label_sched, 4
                )

        print(
            f"\n{Color.BOLD}SUMMARY: {self.stats['pass']} Passed, {self.stats['fail']} Failed{Color.END}\n"
        )

    def apply_config(self, target, sections):
        if os.geteuid() != 0:
            print(
                f"{Color.RED}[ERROR] 'apply' mode requires root privileges. Please run with sudo.{Color.END}"
            )
            sys.exit(1)

        print(f"\n{Color.BOLD}PERFTUNE APPLY: {self.hostname.upper()}{Color.END}")
        self.log(f"Starting application of configuration for: {self.hostname}")

        if (
            "packages" in sections
            and "prerequisites" in target
            and "packages" in target["prerequisites"]
        ):
            self._apply_packages(target["prerequisites"]["packages"])

        if "tuned" in sections and "tuned_profile" in target:
            self._apply_tuned_profile(target["tuned_profile"])

        if (
            "services" in sections
            and "prerequisites" in target
            and "services" in target["prerequisites"]
        ):
            self._apply_services(target["prerequisites"]["services"])

        if "kernel" in sections and "sysctl" in target:
            self._apply_sysctl(target["sysctl"])

        if "network" in sections and "network" in target:
            self._apply_network(target["network"])

        if "cpu" in sections and "cpu" in target:
            self._apply_cpu(target["cpu"])

        if "memory" in sections and "memory" in target:
            self._apply_memory(target["memory"])

        if "storage" in sections and "block_tuning" in target:
            self._apply_storage(target["block_tuning"])

    def _attempt_apply(self, desc, cmd, check_msg=None, failure_hint=None):
        try:
            res = subprocess.run(
                cmd, shell=True, capture_output=True, text=True, check=True
            )
            self.log(f"SUCCESS: {desc}")
            print(f"{Color.GREEN}[APPLIED]{Color.END} {desc}")
            return True
        except subprocess.CalledProcessError as e:
            err = e.stderr.strip() or e.stdout.strip()
            self.log(f"FAIL: {desc} - {err}", "ERROR")
            print(f"{Color.RED}[FAIL]{Color.END} {desc} ({err})")
            if failure_hint:
                print(f"       {Color.YELLOW}Hint: {failure_hint}{Color.END}")
            return False

    def _apply_tuned_profile(self, profile_config):
        print(f"\n{Color.CYAN}[ APPLY: TUNED PROFILE ]{Color.END}")

        profile_name = profile_config.get("name", "perftune-custom")
        profile_dir = Path(f"/etc/tuned/{profile_name}")
        profile_file = profile_dir / "tuned.conf"

        # Build INI content
        content = "# Generated by perftune\n"
        definition = profile_config.get("definition", {})

        if not definition:
            self.log("Empty tuned profile definition, skipping.", "WARNING")
            return

        for section, settings in definition.items():
            content += f"\n[{section}]\n"
            if isinstance(settings, dict):
                for k, v in settings.items():
                    content += f"{k}={v}\n"

        try:
            # Create directory if needed
            if not profile_dir.exists():
                os.makedirs(profile_dir, exist_ok=True)
                self.log(f"Created tuned profile directory: {profile_dir}")

            # Write file if changed
            current_content = self._read_file_safe(profile_file)
            if current_content != content.strip():
                with open(profile_file, "w") as f:
                    f.write(content)
                self.log(f"Wrote tuned profile to {profile_file}")
                print(
                    f"{Color.GREEN}[APPLIED]{Color.END} Created/Updated tuned profile '{profile_name}'"
                )
            else:
                print(
                    f"{Color.GREEN}[OK]{Color.END} Tuned profile '{profile_name}' is up to date"
                )

            # Activate profile
            # Check if already active
            active_profile = self.run_cmd("tuned-adm active")
            if f": {profile_name}" not in active_profile:
                self._attempt_apply(
                    f"Activate tuned profile {profile_name}",
                    f"tuned-adm profile {profile_name}",
                )
            else:
                print(
                    f"{Color.GREEN}[OK]{Color.END} Tuned profile '{profile_name}' is already active"
                )

        except Exception as e:
            self.log(f"Failed to apply tuned profile: {e}", "ERROR")
            print(f"{Color.RED}[FAIL]{Color.END} Apply tuned profile ({e})")

    def _apply_packages(self, packages):
        # Naive package install for EL systems
        if not packages:
            return
        print(f"\n{Color.CYAN}[ APPLY: PACKAGES ]{Color.END}")

        mgr = "dnf" if self.run_cmd("which dnf", check=False) else "yum"
        # Check if 'apt-get' exists for Debian/Ubuntu
        if not self.run_cmd(f"which {mgr}", check=False) and self.run_cmd(
            "which apt-get", check=False
        ):
            mgr = "apt-get"

        for pkg in packages:
            installed = (
                self.report["prerequisites"]["packages"]
                .get(pkg, {})
                .get("installed", False)
            )
            if not installed:
                cmd = f"{mgr} install -y {pkg}"
                self._attempt_apply(f"Install package {pkg}", cmd)
            else:
                self.log(f"Package {pkg} already installed")

    def _apply_services(self, services):
        if not services:
            return
        print(f"\n{Color.CYAN}[ APPLY: SERVICES ]{Color.END}")

        for svc, desired in services.items():
            current = self.report["prerequisites"]["services"].get(svc, {})

            # Enable/Disable
            if "enabled" in desired:
                target_en = desired["enabled"]
                curr_en = current.get("enabled")
                if target_en != curr_en:
                    action = "enable" if target_en == "enabled" else "disable"
                    self._attempt_apply(
                        f"{action.capitalize()} service {svc}",
                        f"systemctl {action} {svc}",
                    )

            # Start/Stop
            target_act = desired.get("active", "active")
            curr_act = current.get("active")
            if "active" in desired or desired.get("enabled") == "enabled":
                if target_act == "active" and curr_act != "active":
                    self._attempt_apply(
                        f"Start service {svc}", f"systemctl start {svc}"
                    )
                elif target_act == "inactive" and curr_act == "active":
                    self._attempt_apply(f"Stop service {svc}", f"systemctl stop {svc}")

            # Tuned Profile
            if svc == "tuned" and "profile" in desired:
                target_prof = desired["profile"]
                curr_prof = current.get("profile")
                if target_prof != curr_prof and target_prof not in [None, "N/A"]:
                    self._attempt_apply(
                        f"Set tuned profile to {target_prof}",
                        f"tuned-adm profile {target_prof}",
                    )

    def _apply_sysctl(self, sysctl_targets):
        print(f"\n{Color.CYAN}[ APPLY: KERNEL SYSCTL ]{Color.END}")
        for param, target_v in sysctl_targets.items():
            if target_v is None or target_v == "":
                continue
            curr_v = self.report["sysctl"].get(param)
            if str(curr_v) != str(target_v):
                self._attempt_apply(
                    f"Set {param}={target_v}", f"sysctl -w {param}='{target_v}'"
                )

    def _apply_network(self, network_targets):
        print(f"\n{Color.CYAN}[ APPLY: NETWORK ]{Color.END}")

        # Global
        if global_targets := network_targets.get("global"):
            if "tcp_congestion_control" in global_targets:
                target_v = global_targets["tcp_congestion_control"]
                curr_v = self.report["network"]["global"]["tcp_congestion_control"][
                    "value"
                ]
                if str(curr_v) != str(target_v) and target_v:
                    self._attempt_apply(
                        f"Set tcp_congestion_control={target_v}",
                        f"sysctl -w net.ipv4.tcp_congestion_control='{target_v}'",
                    )

        # Interfaces
        for iface, iface_targets in network_targets.get("interfaces", {}).items():
            if iface not in self.report["network"]["interfaces"]:
                continue
            iface_data = self.report["network"]["interfaces"][iface]

            if rb_targets := iface_targets.get("ring_buffer"):
                cmds = []
                desc_parts = []
                for k in ["rx", "tx"]:
                    if k in rb_targets:
                        val = rb_targets[k]
                        if str(
                            iface_data.get("ring_buffer", {}).get(k, {}).get("value")
                        ) != str(val):
                            cmds.append(f"{k} {val}")
                            desc_parts.append(f"{k}={val}")
                if cmds:
                    self._attempt_apply(
                        f"Set ring buffer for {iface}: {', '.join(desc_parts)}",
                        f"ethtool -G {iface} {' '.join(cmds)}",
                    )

            if c_targets := iface_targets.get("coalesce"):
                cmds = []
                desc_parts = []
                for k in ["rx_usecs", "tx_usecs"]:
                    if k in c_targets:
                        val = c_targets[k]
                        if str(
                            iface_data.get("coalesce", {}).get(k, {}).get("value")
                        ) != str(val):
                            arg = k.replace("_", "-")
                            cmds.append(f"{arg} {val}")
                            desc_parts.append(f"{k}={val}")
                if cmds:
                    self._attempt_apply(
                        f"Set coalesce for {iface}: {', '.join(desc_parts)}",
                        f"ethtool -C {iface} {' '.join(cmds)}",
                    )

            if o_targets := iface_targets.get("offload"):
                cmds = []
                desc_parts = []
                for feature, val in o_targets.items():
                    curr = iface_data.get("offload", {}).get(feature, {}).get("value")
                    if str(curr) != str(val):
                        cmds.append(f"{feature} {val}")
                        desc_parts.append(f"{feature}={val}")
                if cmds:
                    self._attempt_apply(
                        f"Set offloads for {iface}: {', '.join(desc_parts)}",
                        f"ethtool -K {iface} {' '.join(cmds)}",
                    )

    def _apply_cpu(self, cpu_targets):
        print(f"\n{Color.CYAN}[ APPLY: CPU ]{Color.END}")
        if "governor" in cpu_targets:
            target_gov = cpu_targets["governor"]
            curr_gov = self.report["cpu_governor"]["value"]
            if target_gov and target_gov != curr_gov:
                # Try cpupower first
                if self.run_cmd("which cpupower", check=False):
                    self._attempt_apply(
                        f"Set CPU governor to {target_gov}",
                        f"cpupower frequency-set -g {target_gov}",
                    )
                else:
                    # Fallback to sysfs
                    # Applying to all CPUs
                    cmd = f"for file in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do echo {target_gov} > $file; done"
                    self._attempt_apply(
                        f"Set CPU governor to {target_gov} (sysfs)", cmd
                    )

        if "max_cstate" in cpu_targets:
            target_cstate = cpu_targets["max_cstate"]
            curr_cstate = self.report["cpu_idle"]["value"]
            path = self.report["cpu_idle"]["path"]
            if (
                target_cstate is not None
                and str(target_cstate) != str(curr_cstate)
                and path != "N/A"
            ):
                # Check if writable (check write bit for owner/group/others)
                mode = os.stat(path).st_mode
                if mode & 0o222:
                    self._attempt_apply(
                        f"Set max_cstate to {target_cstate}",
                        f"echo {target_cstate} > {path}",
                        failure_hint="Parameter might be read-only despite permissions.",
                    )
                else:
                    self.log(
                        f"Cannot set max_cstate at runtime: {path} is read-only.",
                        "WARNING",
                    )
                    print(
                        f"{Color.YELLOW}[WARN]{Color.END} max_cstate is read-only at runtime. Add 'processor.max_cstate={target_cstate}' to kernel boot args."
                    )

        if "cpuidle_states" in cpu_targets:
            self._apply_cpu_idle_states(cpu_targets["cpuidle_states"])

    def _apply_cpu_idle_states(self, idle_states_target):
        if not idle_states_target:
            return
        print(f"  {Color.BOLD}Idle States{Color.END}")

        # We need to know which index corresponds to which name
        # We can use the report data for cpu0 as a reference
        name_to_idx = {
            v["name"]: k for k, v in self.report["cpu_idle"].get("states", {}).items()
        }

        has_cpupower = self.run_cmd("which cpupower", check=False) != "N/A"

        for identifier, desired_disable in idle_states_target.items():
            # identifier can be 'state1' or 'C1'
            idx_str = None
            state_name = None

            if identifier in self.report["cpu_idle"].get("states", {}):
                idx_str = identifier
                state_name = self.report["cpu_idle"]["states"][idx_str]["name"]
            elif identifier in name_to_idx:
                state_name = identifier
                idx_str = name_to_idx[state_name]

            if not idx_str:
                self.log(
                    f"Idle state identifier '{identifier}' not found on this system.",
                    "WARNING",
                )
                print(
                    f"    {Color.YELLOW}[WARN]{Color.END} State '{identifier}' not found"
                )
                continue

            idx = idx_str.replace("state", "")
            curr_disable = self.report["cpu_idle"]["states"][idx_str]["disable"]

            if str(curr_disable) != str(desired_disable):
                action_desc = "Disable" if str(desired_disable) == "1" else "Enable"
                if has_cpupower:
                    cmd_flag = "-d" if str(desired_disable) == "1" else "-e"
                    self._attempt_apply(
                        f"{action_desc} idle state {state_name} ({idx_str})",
                        f"cpupower idle-set {cmd_flag} {idx}",
                    )
                else:
                    # Fallback to sysfs for all CPUs
                    cmd = f"for file in /sys/devices/system/cpu/cpu*/cpuidle/{idx_str}/disable; do echo {desired_disable} > $file; done"
                    self._attempt_apply(
                        f"{action_desc} idle state {state_name} ({idx_str}) (sysfs)",
                        cmd,
                    )

    def _apply_memory(self, mem_targets):
        print(f"\n{Color.CYAN}[ APPLY: MEMORY ]{Color.END}")
        if "transparent_hugepage" in mem_targets:
            target_thp = mem_targets["transparent_hugepage"]
            curr_thp = self.report["thp_enabled"]["value"]
            path = self.report["thp_enabled"]["path"]
            if target_thp and target_thp != curr_thp and path != "N/A":
                self._attempt_apply(
                    f"Set transparent_hugepage to {target_thp}",
                    f"echo {target_thp} > {path}",
                )

        if "nr_hugepages" in mem_targets:
            target_hp = mem_targets["nr_hugepages"]
            curr_hp = self.report["static_hugepages"]["value"]
            if target_hp is not None and str(target_hp) != str(curr_hp):
                self._attempt_apply(
                    f"Set vm.nr_hugepages={target_hp}",
                    f"sysctl -w vm.nr_hugepages={target_hp}",
                )

    def _apply_storage(self, block_tuning):
        print(f"\n{Color.CYAN}[ APPLY: STORAGE QUEUE ]{Color.END}")
        defaults = block_tuning.get("defaults") or {}

        # Parse overrides: normalize to dict
        device_overrides = {}
        for path, val in block_tuning.get("mount_overrides", {}).items():
            if not Path(path).exists():
                continue
            override_cfg = val if isinstance(val, dict) else {"nr_requests": val}
            for disk in self.get_physical_disks_for_path(path):
                if disk not in device_overrides:
                    device_overrides[disk] = {}
                device_overrides[disk].update(override_cfg)

        final_device_configs = {}

        for dev, info in self.report["block_devices"].items():
            type_defaults = defaults.get(info["type"], {})
            dev_overrides = device_overrides.get(dev, {})

            # rotational
            target_rot = dev_overrides.get("rotational") or type_defaults.get(
                "rotational"
            )
            curr_rot = info.get("rotational", {}).get("value")
            path_rot = info.get("rotational", {}).get("path")

            if (
                target_rot is not None
                and str(target_rot) != str(curr_rot)
                and path_rot
                and path_rot != "N/A"
            ):
                self._attempt_apply(
                    f"Set rotational={target_rot} for {dev}",
                    f"echo {target_rot} > {path_rot}",
                )

            # nr_requests
            target_nr = dev_overrides.get("nr_requests") or type_defaults.get(
                "nr_requests"
            )
            curr_nr = info.get("nr_requests", {}).get("value")
            path_nr = info.get("nr_requests", {}).get("path")

            if (
                target_nr
                and str(target_nr) != str(curr_nr)
                and path_nr
                and path_nr != "N/A"
            ):
                self._attempt_apply(
                    f"Set nr_requests={target_nr} for {dev}",
                    f"echo {target_nr} > {path_nr}",
                    failure_hint="Value may exceed hardware/driver queue limits.",
                )

            # scheduler
            target_sched = dev_overrides.get("scheduler") or type_defaults.get(
                "scheduler"
            )
            curr_sched = info.get("scheduler", {}).get("value")
            path_sched = info.get("scheduler", {}).get("path")

            if (
                target_sched
                and target_sched != curr_sched
                and path_sched
                and path_sched != "N/A"
            ):
                self._attempt_apply(
                    f"Set scheduler={target_sched} for {dev}",
                    f"echo {target_sched} > {path_sched}",
                )

            # Collect for udev generation
            config_to_persist = {}
            if target_rot is not None:
                config_to_persist["queue/rotational"] = target_rot
            if target_nr:
                config_to_persist["queue/nr_requests"] = target_nr
            if target_sched:
                config_to_persist["queue/scheduler"] = target_sched

            if config_to_persist:
                final_device_configs[dev] = config_to_persist

        # Generate persistent rules based on WWN/Serial
        self._generate_and_write_udev_rules(final_device_configs)

        # Legacy Udev Persistence (pattern based)
        if udev_patterns := block_tuning.get("udev_force_ssd"):
            self._apply_udev_ssd_rules(udev_patterns)

    def _generate_and_write_udev_rules(self, device_configs):
        print(f"\n{Color.CYAN}[ APPLY: UDEV PERSISTENCE ]{Color.END}")

        # Check for tuned conflict
        if (
            self.report["prerequisites"]["services"].get("tuned", {}).get("active")
            == "active"
        ):
            print(
                f"{Color.YELLOW}[WARN] 'tuned' service is active. It may override scheduler/nr_requests settings.{Color.END}"
            )
            print(
                f"       Consider creating a custom tuned profile or disabling tuned if settings do not persist."
            )

        rules_file = "/etc/udev/rules.d/99-perftune.rules"
        content = "# Generated by perftune\n"

        # Track generated rules to handle Multipath (same WWN, multiple devices)
        # Key: match_clause (Identifier), Value: {attrs: dict, rule_str: str, devices: list}
        generated_rules = {}

        for dev, attrs in device_configs.items():
            info = self.report["block_devices"].get(dev)
            if not info:
                continue

            identifiers = info.get("identifiers", {})
            wwn = identifiers.get("wwn")
            serial = identifiers.get("serial")

            match_clause = ""
            if wwn:
                # User observation: lsblk WWN (0x...) matches udev ID_WWN_WITH_EXTENSION exactly.
                match_clause = f'ENV{{ID_WWN_WITH_EXTENSION}}=="{wwn}"'
            elif serial:
                # lsblk SERIAL typically maps to ID_SERIAL_SHORT in udev
                match_clause = f'ENV{{ID_SERIAL_SHORT}}=="{serial}"'
            else:
                self.log(
                    f"Skipping persistent rule for {dev}: No stable identifier (WWN/Serial) found.",
                    "WARNING",
                )
                continue

            # Check for duplicates (Multipath)
            if match_clause in generated_rules:
                existing = generated_rules[match_clause]
                if existing["attrs"] == attrs:
                    # Identical config for same ID - just record the device and skip duplicate rule
                    existing["devices"].append(dev)
                    continue
                else:
                    # Same ID but different config - conflict!
                    self.log(
                        f"CONFLICT: Device {dev} shares ID {match_clause} with {existing['devices']} but has different settings!",
                        "ERROR",
                    )
                    print(
                        f"{Color.RED}[FAIL]{Color.END} Conflict: Multiple paths for same WWN have different settings."
                    )
                    continue

            attr_clauses = []
            for k, v in attrs.items():
                attr_clauses.append(f'ATTR{{{k}}}="{v}"')

            if attr_clauses:
                rule_str = f'ACTION=="add|change", SUBSYSTEM=="block", {match_clause}, {", ".join(attr_clauses)}\n'
                generated_rules[match_clause] = {
                    "attrs": attrs,
                    "rule_str": rule_str,
                    "devices": [dev],
                }

        # Write unique rules
        count = 0
        for data in generated_rules.values():
            content += data["rule_str"]
            count += 1

        try:
            # Check if changed
            current_content = self._read_file_safe(rules_file)
            if current_content != content.strip():
                with open(rules_file, "w") as f:
                    f.write(content)
                self.log(f"Wrote {count} unique udev rules to {rules_file}")
                self._attempt_apply(
                    "Reload and trigger udev rules",
                    "udevadm control --reload-rules && udevadm trigger --subsystem-match=block",
                )
            else:
                print(
                    f"{Color.GREEN}[OK]{Color.END} Udev rules ({count} unique rules) up to date"
                )

        except Exception as e:
            self.log(f"Failed to write udev rules: {e}", "ERROR")
            print(f"{Color.RED}[FAIL]{Color.END} Write udev rules ({e})")

    def _apply_udev_ssd_rules(self, patterns):
        print(f"\n{Color.CYAN}[ APPLY: UDEV FORCE SSD ]{Color.END}")
        rules_file = "/etc/udev/rules.d/60-perftune-ssd.rules"
        content = "# Generated by perftune\n"

        for pattern in patterns:
            content += f'ACTION=="add|change", KERNEL=="{pattern}", ATTR{{queue/rotational}}="0"\n'

        try:
            # Check if changed
            current_content = self._read_file_safe(rules_file)
            if current_content != content.strip():
                with open(rules_file, "w") as f:
                    f.write(content)
                self.log(f"Wrote udev rules to {rules_file}")
                self._attempt_apply(
                    "Reload and trigger udev rules",
                    "udevadm control --reload-rules && udevadm trigger --subsystem-match=block",
                )
            else:
                print(f"{Color.GREEN}[OK]{Color.END} Udev rules up to date")

        except Exception as e:
            self.log(f"Failed to write udev rules: {e}", "ERROR")
            print(f"{Color.RED}[FAIL]{Color.END} Write udev rules ({e})")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Performance tuning audit tool",
        formatter_class=argparse.RawTextHelpFormatter,
    )

    # Primary Argument: Operation
    parser.add_argument(
        "operation",
        nargs="?",
        default="audit",
        choices=["audit", "apply", "snapshot"],
        help="Operation to perform (default: audit)",
    )

    # Global options
    parser.add_argument(
        "-r", "--role", help="Specify a role for configuration layering"
    )

    # Section selection
    valid_sections = [
        "cpu",
        "memory",
        "storage",
        "network",
        "packages",
        "services",
        "kernel",
        "tuned",
        "all",
    ]
    parser.add_argument(
        "-s",
        "--sections",
        nargs="+",
        choices=valid_sections,
        default=["all"],
        help="Sections to include (default: all)",
    )

    # Output options
    default_snapshot_hostname = platform.node().split(".")[0]
    default_snapshot_timestamp = datetime.now().strftime("%F_%H%M")
    default_snapshot_filename = (
        f"saves/{default_snapshot_hostname}-{default_snapshot_timestamp}.yml"
    )

    parser.add_argument(
        "-o",
        "--output",
        help=f"Output file for snapshot (default: {default_snapshot_filename})",
    )
    parser.add_argument("-C", "--comment", help="Add a comment to the snapshot header")
    parser.add_argument(
        "--logfile",
        default="saves/perftune_apply.log",
        help="Log file for applied changes",
    )

    args = parser.parse_args()

    # Determine enabled sections
    enabled_sections = set(args.sections)
    if "all" in enabled_sections:
        enabled_sections = {
            "cpu",
            "memory",
            "storage",
            "network",
            "packages",
            "services",
            "kernel",
            "tuned",
        }
    else:
        # User might specify "all" along with others, or just others. handled by set.
        pass

    # Create Tool
    log_file = args.logfile if args.operation == "apply" else None
    pat = PerformanceAuditTool(role=args.role, log_file=log_file)

    # Load config
    config = pat.load_config()
    target_sysctls = list(config.get("sysctl", {}).keys())

    # Collect Data
    pat.collect_system_data(target_sysctls)

    # Filter config for Audit/Apply based on sections
    # (Snapshot handles filtering internally via the passed argument)
    filtered_config = {}
    if "packages" in enabled_sections or "services" in enabled_sections:
        filtered_config["prerequisites"] = {}
        if "packages" in enabled_sections:
            filtered_config["prerequisites"]["packages"] = config.get(
                "prerequisites", {}
            ).get("packages", [])
        if "services" in enabled_sections:
            filtered_config["prerequisites"]["services"] = config.get(
                "prerequisites", {}
            ).get("services", {})

    if "kernel" in enabled_sections:
        filtered_config["sysctl"] = config.get("sysctl", {})

    if "network" in enabled_sections:
        filtered_config["network"] = config.get("network", {})

    if "cpu" in enabled_sections:
        filtered_config["cpu"] = config.get("cpu", {})

    if "memory" in enabled_sections:
        filtered_config["memory"] = config.get("memory", {})

    if "storage" in enabled_sections:
        filtered_config["block_tuning"] = config.get("block_tuning", {})

    if "tuned" in enabled_sections:
        filtered_config["tuned_profile"] = config.get("tuned_profile", {})

    # Execute Operation
    if args.operation == "audit":
        pat.run_audit(filtered_config)

    elif args.operation == "apply":
        pat.apply_config(filtered_config, enabled_sections)

    elif args.operation == "snapshot":
        outfile = args.output if args.output else default_snapshot_filename
        pat.generate_snapshot(outfile, enabled_sections, comment=args.comment)
        print(f"Snapshot successfully generated at {outfile}")
