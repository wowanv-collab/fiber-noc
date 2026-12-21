"""Чому немає IP: перевіряє MikroTik і таблицю MAC на OLT. Тільки читання."""
import app
from snmp import OID, walk

try:
    dhcp = app.leases()
    print("MikroTik: активних DHCP leases:", len(dhcp))
except Exception as e:
    dhcp = {}
    print("MikroTik ПОМИЛКА:", type(e).__name__, e)

OID["bdfdb"] = ".1.3.6.1.4.1.3320.152.1.1"  # таблиця MAC у гілці BDCOM

for olt in app.CFG["olts"]:
    print("=====", olt["name"])
    for key in ("bridge", "fdb", "qfdb", "bdfdb"):
        try:
            data = walk(olt, key)
            print(f"{key}: {len(data)} рядків")
            for tail, value in list(data.items())[:3]:
                print("   ", tail, "=", value[:40])
        except Exception as e:
            print(key, "ПОМИЛКА:", e)
    try:
        onus, behind = app.read_olt(olt)
        if olt.get("user"):
            __import__("cli").add_macs(olt, behind)
        macs = {m for items in behind.values() for m in items}
        print("MAC за ONU:", len(macs), "| збіглося з MikroTik:", len(macs & set(dhcp)))
    except Exception as e:
        print("ПОМИЛКА:", e)
