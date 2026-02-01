# perftune

A safe, idempotent, and configuration-driven system performance tuner for Linux (RHEL/Rocky/CentOS 9). It supports auditing (dry-run), applying changes, and snapshotting current system state.

## Usage

```bash
# 1. Audit (Check if system matches config)
./perftune.py audit

# 2. Apply (Make changes - requires root)
sudo ./perftune.py apply

# 3. Snapshot (Dump current system state to a YAML file)
# Use --comment to add a note to the snapshot header (e.g., "Baseline before upgrade")
./perftune.py snapshot -o my_server_state.yml --comment "My snapshot comment"

# Filter by section or role
./perftune.py audit -s cpu memory
./perftune.py apply -r db
```

---

## Configuration Hierarchy

Configuration is merged in the following order (last match wins):

1.  `config/defaults.yml` (Global defaults)
2.  `config/os/{os_id}.yml` (OS specific, e.g., `rocky.yml`)
3.  `config/models/{model}.yml` (Hardware specific, e.g., `poweredge_r750.yml`, `vmware.yml`)
4.  `config/roles/{role}.yml` (Server role, e.g., `db.yml`)
5.  `config/hosts/{hostname}.yml` (Host specific overrides)

---

## Tuning Modules

### 1. CPU

Controls power management and latency.

- **Governor**: `performance` is recommended for almost all server workloads to prevent clock frequency ramping lag.
- **C-States**: Deep sleep states save power but introduce wake-up latency.
  - _VMs_: Usually abstracted, but safe to set `performance`.
  - _Bare Metal_: Critical for low-latency DBs. Restricting to C-State 0 or 1 prevents CPU cores from "napping".

### 2. Memory (Hugepages)

Proper memory page tuning is critical for performance.

**The Golden Rules:**

1.  **Virtualization Guests (VMware/KVM VMs):** `madvise`
    - _Why:_ Prevents the guest OS from fighting the hypervisor's memory management. Allows apps (like Java) to request hugepages if configured, but doesn't force it.
2.  **Database Servers:** `never` + Static Hugepages
    - _Why:_ Databases (Postgres, MySQL, Redis, Mongo) manage their own buffer pools. Background THP compaction causes "latency jitter" (micro-stalls).
    - _Pro Tip:_ Disable THP (`never`) and pre-allocate **Static Hugepages** (`vm.nr_hugepages`) for the DB buffer pool to get the TLB hits without the jitter.
3.  **General Compute/HPC:** `always`
    - _Why:_ Maximizes raw throughput.

### 3. Storage (Block Tuning)

Optimizes I/O scheduling and queue depths.

- **Scheduler**:
  - `none`: Best for NVMe, fast SSDs, and **VMs** (let the hypervisor or array handle sorting).
  - `mq-deadline`: Good generic default for local SATA/SAS SSDs.
  - `bfq`: Better for desktop responsiveness or slow rotational HDDs.
- **Queue Depth (`nr_requests`)**:
  - NVMe/Fiber Channel: High depth (1023+) to saturate the bus.
  - SATA SSD: Moderate (256).

#### Persistence & Multipath

- **Udev Rules**: Settings are automatically persisted via a generated udev rule file (`/etc/udev/rules.d/99-perftune.rules`).
  - **Robust Identification**: Devices are matched by their **WWN** (`ID_WWN_WITH_EXTENSION`) or **Serial Number**, ensuring rules apply correctly even if device names (e.g., `/dev/sda`) change after a reboot.
- **Multipath Support**: For SAN environments, `perftune` automatically detects multiple paths sharing the same WWN and generates a **single, deduplicated rule** to configure the underlying storage volume consistently.
- **Tuned Conflict**: If the `tuned` service is active, it may override these settings. `perftune` will warn you if it detects a potential conflict. In this case, consider using a custom `tuned` profile managed by `perftune`.

### 4. Network

- **Ring Buffers**: On bare metal 10Gb+ NICs, increasing RX/TX ring buffers prevents packet drops during micro-bursts.
- **Congestion Control**: `bbr` is generally recommended for Web Servers to improve throughput over the internet.
- **Offloads**: TSO/GSO are usually good, but can be disabled for specific latency-sensitive UDP workloads.
- **Deterministic Auditing**: Network interfaces are sorted alphabetically in snapshots and audit reports to prevent false positives in diffs caused by random boot enumeration order.

### 5. Kernel (Sysctl)

Standard tunable parameters:

- `vm.swappiness`: Reduce to 1-10 for servers to prefer RAM over swap.
- `vm.dirty_ratio`: Controls how much data can sit in RAM before being written to disk.
- `net.core.somaxconn`: Increase for high-connection web servers.

---

## Workload Recommendations (RedHat/Rocky 9)

### Scenario A: Web Server (VM / Cloud)

_Goal: Handle high concurrency, optimize for HTTP traffic._

**Config: `config/roles/web.yml`**

```yaml
sysctl:
  # Allow more incoming connections in the backlog
  net.core.somaxconn: 4096
  # Fast recycling of TIME_WAIT sockets (safe for internal loads)
  net.ipv4.tcp_tw_reuse: 1
  # Swap less, keep cache warm
  vm.swappiness: 10

network:
  global:
    # Google BBR helps with throughput over public internet
    tcp_congestion_control: bbr

block_tuning:
  defaults:
    # In a VM, pass I/O straight to the hypervisor
    ssd:
      scheduler: none
    virtio:
      scheduler: none
```

### Scenario B: Database Server (Bare Metal)

_Goal: Low latency, consistent I/O, no jitter._

**Config: `config/roles/db.yml`**

```yaml
prerequisites:
  packages:
    - tuned
  services:
    tuned:
      enabled: enabled
      profile: throughput-performance

cpu:
  # Pin CPUs to max frequency
  governor: performance
  # Prevent deep sleep states (C-State 0/1) for max responsiveness
  max_cstate: 1

memory:
  # Disable dynamic THP to stop latency spikes
  transparent_hugepage: never
  # Pre-allocate 32GB of static hugepages (assuming 2MB pages: 16384 * 2MB)
  nr_hugepages: 16384

block_tuning:
  defaults:
    nvme:
      scheduler: none
      nr_requests: 4096
    ssd:
      # Local SATA SSDs
      scheduler: mq-deadline
      nr_requests: 1024

network:
  interfaces:
    # Maximize hardware buffers to prevent drops on heavy queries
    eno1:
      ring_buffer:
        rx: 4096
        tx: 4096
```

## Custom Tuned Profiles

You can define a custom `tuned` profile directly in your YAML configuration. This allows for granular control over system tuning profiles without needing to manually create files in `/etc/tuned/`.

**Example Config:**

```yaml
tuned_profile:
  name: "my-custom-db-profile"
  definition:
    main:
      summary: "Custom DB profile for high throughput"
    cpu:
      governor: performance
      energy_perf_bias: performance
    vm:
      transparent_hugepages: never
    sysctl:
      net.core.somaxconn: 4096
```

## Advanced Storage Tuning

### 1. Hardware RAID

When using Hardware RAID, your OS sees a single virtual disk (e.g., `/dev/sda`) backed by multiple physical drives and a large DRAM cache. The default settings for a single SSD often "starve" these arrays.

- **Scheduler**: Always `none`. The RAID controller handles sorting/merging much better than the OS.
- **Queue Depth (`nr_requests`)**: Increase to **512** or **1024**.
  - _Why?_ The OS default (256) is fine for one SSD, but a RAID array can handle far more parallelism. You need to send enough requests to keep _all_ backend disks busy.

**Recommended Config (`config/models/poweredge.yml`):**

```yaml
block_tuning:
  defaults:
    ssd:
      scheduler: none
      nr_requests: 1024 # Saturated queue for RAID controller
```

### 2. SAN Devices (Fibre Channel / iSCSI)

SAN volumes behave similarly to Hardware RAID but share bandwidth across a fabric.

- **Scheduler**: `none`.
- **Queue Depth Calculation**:
  - Avoid setting this arbitrarily high, or you risk "noisy neighbor" issues on the storage array.
  - **Rule of Thumb**: `nr_requests` should roughly match the HBA's LUN Queue Depth capability.
  - _Check HBA Depth_: `cat /sys/module/qla2xxx/parameters/ql2xmaxqdepth` (for QLogic, typically 32 or 64).

**Recommendations:**

- **Legacy/HDD SAN**: **64 - 128**. (Conservative to prevent latency spikes).
- **Modern All-Flash SAN**: **256**. (Standard SSD depth).
- **High-Perf Dedicated LUNs**: **512+** (Only if you have confirmed HBA headroom).

### 3. NVMe Hardware Controllers

Some servers (Dell PowerEdge) with NVMe hardware controllers present devices as `/dev/nvme0n1` but expose queue attributes (like `nr_requests`) under a different path, such as `/sys/block/nvmec0n1`.

- **Automatic Detection**: `perftune` automatically detects this scenario.
- **Handling**: If the standard path is missing, it seamlessly falls back to the alternate `nvmecXnY` path for both auditing and applying changes.
- **Config**: You can target these devices using the standard `nvme` type in your config.
