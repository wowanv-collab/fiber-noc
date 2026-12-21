"""Розбір виводу `show epon onu-information` (BDCOM EPON). Нічого не змінює на OLT.

Запуск: python3 bdcom_onu.py output.txt
"""
import re
import sys
from collections import Counter

START = re.compile(r"^EPON\d+/\d+:\d+\s")
STOP = re.compile(r"^(Interface\s|IntfName|-{4,}|\S+[#>])")
ROW = re.compile(
    r"^(?P<onu>EPON\d+/\d+:\d+)\s+(?P<vendor>\S+)\s+(?P<model>\S+)\s+"
    r"(?P<mac>[0-9a-fx]{4}\.[0-9a-fx]{4}\.[0-9a-fx]{4})\s+(?P<description>.*?)\s+"
    r"(?P<bind>static|dynamic)\s+(?P<status>\S+)\s+(?P<reason>.*?)\s*$",
    re.IGNORECASE,
)


SIGNAL = {
    "temperature_c": r"operating temperature\(degree\)",
    "voltage_v": r"supply voltage\(V\)",
    "bias_ma": r"bias current\(mA\)",
    "tx_dbm": r"transmitted power\(DBm\)",
    "rx_dbm": r"received power\(DBm\)",
}


def parse_signal(text):
    """Вивід `... onu ctc optical-transceiver-diagnosis` у словник чисел."""
    result = {}
    for key, label in SIGNAL.items():
        m = re.search(label + r":\s*(-?\d+(?:\.\d+)?)", text, re.IGNORECASE)
        if m:
            result[key] = float(m.group(1))
    return result


def parse_olt_rx(text):
    """`show epon optical-transceiver-diagnosis interface epon0/N`: {ONU: дБм на OLT}."""
    rows = re.findall(r"^(epon\d+/\d+:\d+)\s+(-?\d+(?:\.\d+)?)\s*$", text,
                      re.IGNORECASE | re.MULTILINE)
    return {onu.upper(): float(rx) for onu, rx in rows}


def level(rx, warn=-24.0, crit=-26.0, high=-8.0):
    """Орієнтовні пороги, дБм."""
    if rx <= crit:
        return "критично"
    if rx <= warn:
        return "увага"
    if rx > high:
        return "зависокий"
    return "норма"


def parse(text):
    """Повертає (список ONU, список нерозпізнаних записів)."""
    onus, bad, buf = [], [], ""

    def flush():
        nonlocal buf
        if buf:
            bad.append(buf)
        buf = ""

    for line in text.splitlines():
        if START.match(line):
            flush()
            buf = line
        elif STOP.match(line):
            flush()
            continue
        elif buf:
            buf += line  # термінал переніс довгий рядок
        else:
            continue
        match = ROW.match(buf)
        if match:
            onus.append(match.groupdict())
            buf = ""
    flush()
    return onus, bad


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Вкажіть файл із виводом: python3 bdcom_onu.py output.txt")
    with open(sys.argv[1], encoding="utf-8", errors="replace") as f:
        text = f.read()
    signal = parse_signal(text)
    if "rx_dbm" in signal:
        print(signal, level(signal["rx_dbm"]))
        sys.exit()
    olt_rx = parse_olt_rx(text)
    if olt_rx:
        for onu, rx in olt_rx.items():
            print(f"{onu:<12} {rx}")
        values = olt_rx.values()
        print(f"\nONU: {len(olt_rx)}, від {min(values)} до {max(values)} дБм")
        sys.exit()
    onus, bad = parse(text)
    for o in onus:
        print(f"{o['onu']:<12} {o['mac']}  {o['status']:<16} {o['reason']}")
    print("\nРазом:", len(onus), dict(Counter(o["status"] for o in onus)))
    if bad:
        print("Не розпізнано:", *bad, sep="\n")
