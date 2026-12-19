# spoofer.py — Windows HWID Spoofer (Usermode + Driver Staging)

> A Windows-only CLI tool that randomizes hardware identifiers: MAC address (live, via registry + adapter bounce), `MachineGuid` (live for usermode readers), and — staged for next boot — disk serial and SMBIOS UUID. The disk/SMBIOS changes require a **signed kernel driver** that the script does not include; it only writes the staging registry keys and registers a boot-start service.

**Context first:** This is an **HWID spoofer** — the class of tool used to evade hardware-bans (anti-cheat bans, license locks, trial resets, etc.). The usermode parts (MAC, MachineGuid) work as described and take effect immediately. The kernel parts (disk serial, SMBIOS UUID) are **incomplete** — the script stages values and registers a service, but without a signed driver that actually reads those keys and patches the IOCTL responses, nothing changes on reboot. The file says this explicitly in its header comment and in `stage_driver()`.

---

## What it does, piece by piece

### Admin check
Exits immediately if not running as administrator (`IsUserAnAdmin()`). Every registry write and `sc` call needs elevation.

### MAC spoofing (live)
1. Lists adapters via PowerShell `Get-NetAdapter`, serialized as JSON.
2. Walks `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}\<NNNN>` looking for a subkey whose `DriverDesc` matches the chosen adapter's friendly name.
3. Reads the existing `NetworkAddress` value (if any) into the backup.
4. Generates a random MAC: 12 hex chars, with the second hex digit forced to `2`, `6`, `A`, or `E` (locally-administered, unicast — the correct bit pattern for a spoofed MAC).
5. Writes it to `NetworkAddress` (REG_SZ) on the adapter's class key.
6. **Bounces the adapter** via PowerShell: `Disable-NetAdapter` → sleep 1.2s → `Enable-NetAdapter`. This makes Windows re-read `NetworkAddress` without a reboot.

### MachineGuid spoofing (live for usermode readers)
1. Reads `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` into the backup.
2. Generates a random lowercase GUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
3. Writes it back.
4. Notes that usermode readers see the new value immediately, but kernel-mode readers may have cached the old one until reboot.

### Disk serial spoofing (staged, needs driver)
1. Generates a random serial in the format `XXXXXXXX-XXXXXXXX-XXXXXXXX` (uppercase alnum).
2. Writes it to `HKLM\SYSTEM\CurrentControlSet\Services\disk\Enum\SpoofSerial` (REG_SZ).
3. Backs up the current serial via PowerShell `(Get-Disk | Select-Object -First 1).SerialNumber`.
4. **Does not change anything yet.** The value sits in the staging key until a boot-time driver reads it and rewrites the disk's IOCTL responses.

### SMBIOS UUID spoofing (staged, needs driver)
1. Generates a random GUID.
2. Writes it to `HKLM\SYSTEM\CurrentControlSet\Services\mssmbios\Data\SpoofUUID` (REG_SZ).
3. Backs up the current UUID via PowerShell `(Get-CimInstance Win32_ComputerSystemProduct).UUID`.
4. Same caveat — needs the driver.

### Driver staging (`stage_driver`)
1. Checks the driver path exists. If not, prints a warning and returns `False` — the registry staging is still written, but nothing will change on reboot.
2. Runs `sc create hwidspoof type= kernel start= boot binPath= <abs path> DisplayName= "HWID Spoof Helper"`.
3. Runs `sc description hwidspoof "HWID spoof helper (signed driver required)"`.
4. Tolerates "already exists" from `sc`.

The header comment is honest about the wall: **Windows refuses to load unsigned kernel drivers** (unless test-signing or a vulnerable-driver exploit is in play). The script doesn't ship a driver and can't sign one — that's the user's problem.

### Backup / restore
- Before touching anything, writes `spoofer_backup_<YYYYMMDD_HHMMSS>.json` containing the original values keyed as `MAC::<adapter>`, `MACHINEGUID`, `DISK_SERIAL`, `SMBIOS_UUID`.
- `--restore <backup.json>` reads the file and:
  - For MAC: finds the class key, writes back the original `NetworkAddress` (or deletes it if it was empty), bounces the adapter.
  - For MachineGuid: writes back the original (or deletes it).
  - For disk serial / SMBIOS UUID: writes the original back to the staging keys — **restore is also staged and applies on reboot via the driver**.

### CLI
```
python spoofer.py                 # interactive: pick adapter, answer y/n for each item, optionally give driver path
python spoofer.py --list          # list adapters and exit
python spoofer.py --restore FILE  # restore from a backup JSON
```

---

## Requirements

- **Windows 10/11**
- **Python 3.10+**
- **Administrator privileges** (hard exit if not)
- PowerShell available on PATH (used for `Get-NetAdapter`, `Get-Disk`, `Get-CimInstance`, and adapter bouncing)
- `sc.exe` on PATH (standard on Windows)
- A **signed kernel driver** (`.sys`) if you want the disk/SMBIOS changes to actually apply — the script does not provide one

No third-party pip packages. Uses stdlib `winreg`, `ctypes`, `subprocess`, `json`, etc.

---

## Running it

```bash
# elevated prompt
python spoofer.py
```

Interactive flow:
1. Lists adapters with index, name, MAC.
2. Asks for adapter index (`-1` to skip MAC).
3. Asks y/n for MachineGuid, disk serial, SMBIOS UUID.
4. Asks for path to a signed `.sys` driver (blank to skip driver install).
5. Applies what it can, writes backup JSON, prints the restore command.

---

## What actually works vs. what's a stub

| Target | Mechanism | Works? |
|--------|-----------|--------|
| **MAC** | `NetworkAddress` reg value + adapter bounce | ✅ Yes, live, no reboot |
| **MachineGuid** | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` | ✅ Yes for usermode readers; kernel readers may cache until reboot |
| **Disk serial** | `SpoofSerial` staging key + boot driver | ⚠️ Only if you supply a signed driver that reads the key and patches the IOCTL |
| **SMBIOS UUID** | `SpoofUUID` staging key + boot driver | ⚠️ Same — driver required |

The MAC and MachineGuid changes are real and immediate. The disk/SMBIOS changes are **inert without a driver** — the registry keys are written and a service is registered, but nothing reads them, so nothing changes.

---

## What this is *not*

- **Not a complete spoofer.** The two most-checked identifiers by anti-cheats (disk serial, SMBIOS UUID) are the two that don't work without a driver the script doesn't include.
- **Not a driver.** It stages and registers; it doesn't implement.
- **Not signed.** The service it creates points at a driver *you* must provide and sign. Windows will refuse to load an unsigned kernel driver on a normal (non-test-signing) system.
- **Not anti-cheat bypass.** Modern kernel anti-cheats (EAC, BattlEye, Vanguard, Ricochet) check far more than these four values — EFI variables, TPM, GPU serial, monitor EDID, volume serial, motherboard serial, CPU ID, etc. Spoofing four values is a drop in the bucket.
- **Not stealthy.** `sc create ... start= boot`, `Disable-NetAdapter`/`Enable-NetAdapter`, `taskkill`-adjacent behavior, and PowerShell subprocess calls are all loud to EDR.
- **Not reversible for kernel items without the driver.** The restore path also stages values — so without the driver, restore for disk/SMBIOS also does nothing on reboot.

---

## Known quirks and bugs

- **`find_class_key` matches on `DriverDesc`.** That's the adapter's description string, which is usually the same as the `Get-NetAdapter` `InterfaceDescription`, but not guaranteed — some adapters report a different friendly name. If it doesn't match, you get `couldn't find class key`.
- **`random_mac()`** forces the second hex digit to `2/6/A/E`, which sets the locally-administered bit and clears the multicast bit — correct. But it doesn't avoid the all-zero or broadcast patterns, and it doesn't check for collisions with an existing MAC on the same segment.
- **`bounce_adapter`** uses `Disable-NetAdapter` / `Enable-NetAdapter` by name. If the adapter name has spaces or special characters, the PowerShell string interpolation is unquoted-safe only because it's wrapped in single quotes — but a name containing a single quote would break it.
- **MachineGuid restore** deletes the value if the original was empty, which would break Windows activation / some licensing checks. The backup is written before the change, so it's recoverable — but only if you keep the JSON.
- **Disk serial backup** uses `(Get-Disk | Select-Object -First 1).SerialNumber` — first disk only. Multi-disk systems only back up / spoof the first one.
- **`stage_driver`** doesn't check whether the driver is actually signed. It just checks the file exists and runs `sc create`. Windows will refuse to load it at boot if unsigned — the service will fail silently.
- **`sc create` argument parsing** — `sc` requires a space after `type=`, `start=`, `binPath=` (e.g. `type= kernel`, not `type=kernel`). The script does this correctly, but it's a common footgun if you edit it.
- **Restore for disk/SMBIOS** writes the original value to the staging key, which means **restore also requires the driver and a reboot** to take effect. If the driver was never installed, restore does nothing for those two fields.
- **No confirmation prompt** before killing/bouncing the adapter. Bouncing drops network connectivity for ~1.2s, which can disconnect RDP/VPN sessions mid-operation.
- **The backup JSON is written to the current working directory**, not next to the script. If you run it from `C:\Windows\System32`, the backup lands there.

---

## Security / ethical notes

This is an **HWID spoofer** — a tool in the anti-cheat-evasion / ban-evasion category. The usermode parts (MAC, MachineGuid) are the same techniques used by legitimate privacy tools (MAC randomization, telemetry opt-out), but the framing here — staging disk serial and SMBIOS UUID behind a boot-start driver — is specifically about defeating hardware fingerprinting.

Things to be aware of:

- **Using it to evade a ban** on a service you agreed to terms for (game anti-cheat, license server, etc.) is a ToS violation and, depending on jurisdiction and the service, potentially a CFAA/CMA issue. It's also a losing game — modern anti-cheats fingerprint far more than four values.
- **A boot-start kernel driver is a big deal.** Loading an unsigned driver requires test-signing mode (which weakens the whole system) or a vulnerable-driver exploit. A signed driver you didn't write is a supply-chain risk — you're trusting whoever built it with kernel-mode code on your machine.
- **MachineGuid changes can break Windows activation, Windows Hello, and some DRM.** Back up and keep the JSON.
- **MAC spoofing can violate network policy** (corporate, ISP, campus) and can break DHCP leases or 802.1X auth.
- **The backup JSON contains your real hardware IDs.** Treat it as sensitive — it's a fingerprint of your machine.

If you're testing on your own machine to learn how Windows exposes these identifiers, back up first, use a VM if you can, and don't load a driver you didn't build or verify.

---

## Version / attribution

No version string, no author banner, no URLs in the file. The comment style and the `hwidspoof` service name are generic — this matches the pattern of publicly circulated HWID spoofer scripts.

---

## Disclaimer

This file is a **hardware identifier spoofer**. The usermode portions (MAC, MachineGuid) perform real, persistent changes to your Windows registry and network adapter state. The kernel portions stage values and register a boot-start service, but do nothing without a signed driver you supply yourself.

If you found this on a machine you don't recognize, treat it as a ban-evasion / anti-forensics indicator. If you're considering using it to evade a ban, understand that it's a ToS violation, it's incomplete against modern anti-cheat, and loading an untrusted kernel driver is a serious security risk. If you're studying how Windows exposes hardware identifiers, use a VM and back up first.
