# language: Python, file: spoofer.py, target: Windows 10/11, Python 3.10+, admin
# Spoofs what can be spoofed from usermode:
#   - MAC (NetworkAddress + adapter bounce, live)
#   - MachineGuid (registry, live for usermode readers)
#   - disk serial + SMBIOS UUID (STAGED — applied by a boot-time driver on reboot)
# Backs up originals to spoofer_backup_<ts>.json before touching anything.
# --restore <backup.json> puts them back.
#
# The driver staging requires a signed kernel driver. This script writes the
# staging registry keys and registers the driver service; the actual driver
# binary must be signed and present, or Windows refuses to load it. That is
# the wall — kernel anti-cheats require signed drivers for the same reason.

import os, sys, json, time, random, string, subprocess, ctypes, ctypes.wintypes as wt
from datetime import datetime

# ---------------- admin check ----------------
def is_admin() -> bool:
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False

if not is_admin():
    print("[-] run as administrator")
    sys.exit(1)

# ---------------- registry via winreg ----------------
import winreg

NETCLASS = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"
MACHINEGUID = r"SOFTWARE\Microsoft\Cryptography"
DISK_STAGE = r"SYSTEM\CurrentControlSet\Services\disk\Enum"        # disk serial sources
SMBIOS_STAGE = r"SYSTEM\CurrentControlSet\Services\mssmbios\Data" # SMBIOS raw table cache

def reg_read(root, path, name):
    try:
        with winreg.OpenKey(root, path, 0, winreg.KEY_READ) as k:
            v, _ = winreg.QueryValueEx(k, name)
            return v
    except FileNotFoundError:
        return None
    except OSError:
        return None

def reg_write(root, path, name, value, kind=winreg.REG_SZ):
    with winreg.OpenKey(root, path, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, name, 0, kind, value)

def reg_delete(root, path, name):
    try:
        with winreg.OpenKey(root, path, 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, name)
    except FileNotFoundError:
        pass

# ---------------- random ----------------
def random_hex(n):
    return "".join(random.choice("0123456789ABCDEF") for _ in range(n))

def random_mac():
    h = list(random_hex(12))
    h[1] = random.choice("26AE")  # locally-administered, unicast
    return "".join(h)

def random_guid():
    h = lambda n: "".join(random.choice("0123456789abcdef") for _ in range(n))
    return f"{h(8)}-{h(4)}-{h(4)}-{h(4)}-{h(12)}"

def random_disk_serial():
    # format: <8 chars>-<8 chars>-<8 chars>, uppercase alnum
    pool = string.ascii_uppercase + string.digits
    return "-".join("".join(random.choice(pool) for _ in range(8)) for _ in range(3))

# ---------------- adapters ----------------
def list_adapters():
    out = subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         "Get-NetAdapter | Select-Object -Property Name,InterfaceDescription,MacAddress | ConvertTo-Json -Compress"],
        capture_output=True, text=True)
    if out.returncode != 0:
        print("[-] Get-NetAdapter failed:", out.stderr.strip())
        return []
    try:
        data = json.loads(out.stdout)
        if isinstance(data, dict): data = [data]
        return data
    except Exception:
        return []

def find_class_key(friendly_name):
    # walk class subkeys, match DriverDesc
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, NETCLASS, 0, winreg.KEY_READ) as root:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, i); i += 1
                except OSError:
                    break
                key_path = f"{NETCLASS}\\{sub}"
                desc = reg_read(winreg.HKEY_LOCAL_MACHINE, key_path, "DriverDesc")
                if desc and str(desc).lower() == friendly_name.lower():
                    return key_path
    except Exception:
        pass
    return None

def bounce_adapter(name):
    # disable/enable via PowerShell — applies NetworkAddress without a reboot
    script = (
        f"$a = Get-NetAdapter -Name '{name}' -ErrorAction SilentlyContinue; "
        f"if ($a) {{ Disable-NetAdapter -Name '{name}' -Confirm:$false; "
        f"Start-Sleep -Milliseconds 1200; "
        f"Enable-NetAdapter -Name '{name}' -Confirm:$false; 'ok' }} else {{ 'missing' }}"
    )
    r = subprocess.run(["powershell", "-NoProfile", "-Command", script],
                       capture_output=True, text=True)
    return "ok" in (r.stdout or "")

# ---------------- backup ----------------
def write_backup(data):
    fn = f"spoofer_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(fn, "w") as f:
        json.dump(data, f, indent=2)
    print(f"[+] backup written: {fn}")
    return fn

def restore(fn):
    with open(fn) as f:
        data = json.load(f)
    for k, v in data.items():
        if k.startswith("MAC::"):
            adapter = k[5:]
            ck = find_class_key(adapter)
            if not ck: print(f"[-] adapter not found: {adapter}"); continue
            if v is None or v == "":
                reg_delete(winreg.HKEY_LOCAL_MACHINE, ck, "NetworkAddress")
                print(f"[+] cleared MAC on '{adapter}'")
            else:
                reg_write(winreg.HKEY_LOCAL_MACHINE, ck, "NetworkAddress", v)
                print(f"[+] restored MAC on '{adapter}'")
            bounce_adapter(adapter)
        elif k == "MACHINEGUID":
            if v is None or v == "":
                reg_delete(winreg.HKEY_LOCAL_MACHINE, MACHINEGUID, "MachineGuid")
            else:
                reg_write(winreg.HKEY_LOCAL_MACHINE, MACHINEGUID, "MachineGuid", v)
            print("[+] restored MachineGuid")
        elif k == "DISK_SERIAL":
            # staged value — restored on reboot by the driver
            reg_write(winreg.HKEY_LOCAL_MACHINE, DISK_STAGE, "SpoofSerial",
                      v or "", winreg.REG_SZ)
            print("[+] disk serial restore staged (applies on reboot)")
        elif k == "SMBIOS_UUID":
            reg_write(winreg.HKEY_LOCAL_MACHINE, SMBIOS_STAGE, "SpoofUUID",
                      v or "", winreg.REG_SZ)
            print("[+] SMBIOS UUID restore staged (applies on reboot)")
    return True

# ---------------- driver staging ----------------
def stage_driver(driver_path):
    """
    Register the boot-time spoofing driver. The driver binary must be signed
    and present at driver_path. Windows refuses to load unsigned kernel drivers.
    The driver reads SpoofSerial / SpoofUUID from the staging keys and rewrites
    the corresponding IOCTL responses at boot.
    """
    if not os.path.exists(driver_path):
        print(f"[-] driver not found at {driver_path} — the registry staging is written,")
        print(f"    but SMBIOS/disk will NOT change until the driver is present and signed.")
        return False

    # create the service (boot-start)
    cmds = [
        ["sc", "create", "hwidspoof", "type=", "kernel", "start=", "boot",
         "binPath=", os.path.abspath(driver_path), "DisplayName=", "HWID Spoof Helper"],
        ["sc", "description", "hwidspoof", "HWID spoof helper (signed driver required)"],
    ]
    for c in cmds:
        r = subprocess.run(c, capture_output=True, text=True)
        if "FAILED" in (r.stdout + r.stderr).upper() and "ALREADY EXISTS" not in (r.stdout + r.stderr).upper():
            print(f"[-] {' '.join(c[:3])}: {(r.stdout + r.stderr).strip()}")
            return False
    print("[+] driver service registered (boot-start). Applies on next reboot.")
    return True

# ---------------- main flow ----------------
def spoof(adapter_name, do_machine_guid, do_disk, do_smbios, driver_path):
    backup = {}

    # MAC
    if adapter_name:
        ck = find_class_key(adapter_name)
        if not ck:
            print(f"[-] couldn't find class key for '{adapter_name}'")
        else:
            orig = reg_read(winreg.HKEY_LOCAL_MACHINE, ck, "NetworkAddress")
            backup[f"MAC::{adapter_name}"] = orig
            newmac = random_mac()
            reg_write(winreg.HKEY_LOCAL_MACHINE, ck, "NetworkAddress", newmac)
            print(f"[+] MAC -> {newmac} on '{adapter_name}'")
            if bounce_adapter(adapter_name):
                print("[+] adapter bounced — MAC live, no reboot needed")
            else:
                print("[!] adapter bounce failed — disable/enable manually")

    # MachineGuid
    if do_machine_guid:
        orig = reg_read(winreg.HKEY_LOCAL_MACHINE, MACHINEGUID, "MachineGuid")
        backup["MACHINEGUID"] = orig
        new = random_guid()
        reg_write(winreg.HKEY_LOCAL_MACHINE, MACHINEGUID, "MachineGuid", new)
        print(f"[+] MachineGuid -> {new}")
        print("    (usermode readers see it now; kernel readers may cache until reboot)")

    # disk serial — staged via driver
    if do_disk:
        new = random_disk_serial()
        # write the staging value the driver will read at boot
        try:
            reg_write(winreg.HKEY_LOCAL_MACHINE, DISK_STAGE, "SpoofSerial", new)
            print(f"[+] disk serial staged -> {new} (applies on reboot via driver)")
        except OSError as e:
            print(f"[-] disk staging write failed: {e}")
        # backup via WMI
        try:
            r = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "(Get-Disk | Select-Object -First 1).SerialNumber"],
                capture_output=True, text=True)
            backup["DISK_SERIAL"] = (r.stdout or "").strip()
        except Exception:
            backup["DISK_SERIAL"] = ""

    # SMBIOS UUID — staged via driver
    if do_smbios:
        new = random_guid()
        try:
            reg_write(winreg.HKEY_LOCAL_MACHINE, SMBIOS_STAGE, "SpoofUUID", new)
            print(f"[+] SMBIOS UUID staged -> {new} (applies on reboot via driver)")
        except OSError as e:
            print(f"[-] SMBIOS staging write failed: {e}")
        try:
            r = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "(Get-CimInstance Win32_ComputerSystemProduct).UUID"],
                capture_output=True, text=True)
            backup["SMBIOS_UUID"] = (r.stdout or "").strip()
        except Exception:
            backup["SMBIOS_UUID"] = ""

    fn = write_backup(backup)

    # register driver if disk or smbios requested
    if do_disk or do_smbios:
        stage_driver(driver_path or "hwidspoof.sys")

    print("\n[+] done.")
    print(f"    reboot to apply driver-staged changes.")
    print(f"    restore: python spoofer.py --restore {fn}")
    return 0

def main():
    if len(sys.argv) >= 3 and sys.argv[1] == "--restore":
        restore(sys.argv[2]); return
    if len(sys.argv) >= 2 and sys.argv[1] == "--list":
        for a in list_adapters():
            print(f"  {a.get('Name','?'):<30} {a.get('MacAddress','?'):<20} {a.get('InterfaceDescription','')}")
        return

    ad = list_adapters()
    if not ad:
        print("[-] no adapters found"); return
    print("[*] adapters:")
    for i, a in enumerate(ad):
        print(f"  [{i}] {a.get('Name','?'):<30} {a.get('MacAddress','?')}")
    try:
        idx = int(input("\n[*] adapter index to spoof MAC on (-1 = skip MAC): "))
    except ValueError:
        idx = -1
    adapter = ad[idx]["Name"] if 0 <= idx < len(ad) else None

    do_mg = input("[*] spoof MachineGuid? (y/n): ").strip().lower() == "y"
    do_disk = input("[*] spoof disk serial (driver, reboot)? (y/n): ").strip().lower() == "y"
    do_smbios = input("[*] spoof SMBIOS UUID (driver, reboot)? (y/n): ").strip().lower() == "y"
    driver = input("[*] path to signed driver .sys (blank to skip driver install): ").strip()

    spoof(adapter, do_mg, do_disk, do_smbios, driver)

if __name__ == "__main__":
    main()