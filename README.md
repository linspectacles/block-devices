# Block Devices

**Expose. Explore. Explain.**

Block Devices is a read-only Linux block-device topology, geometry, mapping and signature inspector. Normal inventory acquisition stays close to the kernel's sysfs block model, with deeper actions kept explicit.

Current release: **0.2.3**

Repository: <https://github.com/linspectacles/block-devices>

<p align="center">
  <a href="https://github.com/linspectacles/linspectacles/blob/main/screenshots/applets/block-devices.png">
    <img
      src="https://raw.githubusercontent.com/linspectacles/linspectacles/main/screenshots/applets/block-devices.png"
      alt="Block Devices screenshot"
      width="900"
    >
  </a>
</p>

## Overview

Block Devices answers a focused question: **what block devices exist, how are they related, and what geometry or signatures does the kernel/device interface report?**

Block Devices draws inspiration from the storage-inspection spirit of **Microsoft Sysinternals DiskExt, DiskView, NTFSInfo and LDMDump**. It is not a port of those tools: the implemented model is Linux-native and follows sysfs block topology, geometry, mappings and explicitly requested signature information.

The applet reports information available from its documented Linux sources. Data that is unavailable, restricted, or not reported by those sources remains explicitly unavailable rather than being inferred.

## Highlights

- Primary inventory from `/sys/class/block` and per-device sysfs attributes.
- Partition start/end/offset/length information plus logical/physical block geometry, alignment and discard metadata where exposed.
- Explicit parent/partition, holders and slaves relationships.
- Selected-device **Device Details...** dialog with **Layout**, **Mapping** and **Signatures** tabs. Layout uses the current snapshot and, for a selected partition, uses its parent block device as the layout context; Mapping uses the current snapshot; opening Signatures performs the explicit ordinary `libblkid` probe, which is never run by ordinary Refresh. If raw-device access is restricted, the Signatures tab can offer one explicit selected-device privileged retry through `pkexec` and `blkid -p`; privileged results use the LinSpectacles privilege provenance palette and collapse when the user leaves the Signatures tab.
- Deeper Device Mapper and MD RAID metadata where exposed by the collected kernel interfaces.

## Data sources and acquisition

- `/sys/class/block` and per-device sysfs attributes.
- `/sys/class/block/<device>/holders` and `/sys/class/block/<device>/slaves`.
- `libblkid` only when the selected-device **Signatures** tab is opened. If ordinary raw-device access is restricted, an explicit one-shot privileged retry uses `pkexec` with `blkid -p` for that selected device only.

The optional privileged retry applies only to the selected-device Signatures query; it does not elevate the ordinary block-device inventory.

## Interface

Block Devices follows the LinSpectacles inventory + **Metadata Details** pattern where applicable: an acquired inventory remains separate from the details for the selected record, and search/filter controls operate on the data the applet has actually collected.

**Options** provides **Appearance**, **Sources**, **Export**, and **About**.

## Read-only and scope boundaries

Ordinary Refresh does not invoke `lsblk`, the `blkid` CLI, `udevadm`, `dmsetup`, `mdadm`, LVM tools, mount tools or SMART tools. The applet does not inspect mounted-filesystem internals, file-to-sector mappings, performance counters or perform storage administration.

## Useful keyboard shortcuts

| Command | Shortcut |
| --- | --- |
| Show / hide Metadata Details | `F3` |
| Open selected-device details | `F4` |
| Toggle Horizontal / Vertical details | `Ctrl+L` |
| Refresh block inventory | `Shift+F5` |
| Options | `Ctrl+/` |

## Running from source

The supplied source is directly runnable on Linux. The Python-side requirements are:

- Python 3.
- PyQt6 for the graphical interface.

Create a local virtual environment if you do not already have the required Python packages in the environment you want to use:

The standalone launcher imports the `linspectacles_block_devices` package. If your extracted source folder has a different name (for example, `block-devices-main` after downloading from GitHub), rename it to `linspectacles_block_devices` first. Run the following commands from its parent directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install PyQt6
python3 linspectacles_block_devices/standalone.py
```

## LinSpectacles Hub

This applet can run independently, but it can also be installed and used inside **[LinSpectacles Hub](https://github.com/linspectacles/linspectacles-hub)**.

LinSpectacles Hub is the optional workbench for the LinSpectacles applet family. It provides shared applet discovery, navigation and management while each inspector remains independently runnable.

To install a portable or user applet through the Hub, open **Configuration... → Applets** and add the applet ZIP. Once discovered, the applet can be enabled and opened from the Hub navigation.

System-installed applets are discovered by the Hub from its system applet store and remain managed by the system package manager.

## Source layout and LinSpectacles integration

The applet source is contained in:

```text
linspectacles_block_devices/
├── __init__.py
├── applet.json
├── LICENSE
├── README.md
├── standalone.py
└── block_devices/
    ├── __init__.py
    ├── _support.py
    ├── applet.py
    ├── block_devices.py
    └── icon.png
```

`applet.json` defines the applet's LinSpectacles identity and integration metadata. `standalone.py` provides direct standalone launching, while the applet entrypoint allows the same inspector to run inside LinSpectacles Hub.

## Configuration

Block Devices saves Metadata Details visibility and layout, splitter sizes for each layout, column widths and visibility, and sorting.

Persisted UI state does not grant the applet permission to modify the inspected Linux subsystem.

## License

GNU General Public License v3.0 or later. See [`LICENSE`](LICENSE).

## Links

- LinSpectacles organisation: <https://github.com/linspectacles/>
- LinSpectacles Hub: <https://github.com/linspectacles/linspectacles-hub>
- LinSpectacles Fedora COPR: <https://copr.fedorainfracloud.org/coprs/brunonlinespace/linspectacles/>
- Repository: <https://github.com/linspectacles/block-devices>
- Issues: <https://github.com/linspectacles/block-devices/issues>

<p align="center">
  <a href="https://github.com/linspectacles/block-devices">
    <img
      src="block_devices/icon.png"
      alt="Block Devices"
      width="256"
    >
  </a>
</p>
